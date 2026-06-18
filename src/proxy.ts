import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

// In-memory store for rate limiting with active cleanup to prevent memory leaks.
const rateLimit = new Map<string, { count: number; startTime: number }>();
let lastCleanupTime = Date.now();
const CLEANUP_INTERVAL_MS = 5 * 60 * 1000; // Cleanup every 5 minutes

function pruneExpiredLimits() {
  const now = Date.now();
  const windowMs = 60 * 1000;
  for (const [ip, data] of rateLimit.entries()) {
    if (now - data.startTime > windowMs) {
      rateLimit.delete(ip);
    }
  }
  lastCleanupTime = now;
}

export function proxy(request: NextRequest) {
  // Only apply rate limiting to /api routes
  if (!request.nextUrl.pathname.startsWith('/api')) {
    return NextResponse.next();
  }

  // Lazy cleanup to avoid memory leak from accumulated IPs
  if (Date.now() - lastCleanupTime > CLEANUP_INTERVAL_MS) {
    pruneExpiredLimits();
  }

  // Identify user by IP (handles proxies like Cloudflare/Vercel/Nginx)
  let ip = request.headers.get('x-forwarded-for')?.split(',')[0] ?? '127.0.0.1';
  if (ip === '::1') ip = '127.0.0.1';

  const limit = 150; // Requests per window
  const windowMs = 60 * 1000; // 1 minute window
  const now = Date.now();

  if (!rateLimit.has(ip)) {
    rateLimit.set(ip, { count: 0, startTime: now });
  }

  const data = rateLimit.get(ip)!;

  // Reset window if time passed
  if (now - data.startTime > windowMs) {
    data.count = 0;
    data.startTime = now;
  }

  data.count++;

  // Check limit
  if (data.count > limit) {
    return new NextResponse(
      JSON.stringify({ 
        success: false, 
        message: 'Too Many Requests',
        error: "Terlalu banyak permintaan. Mohon tunggu sebentar."
      }),
      { status: 429, headers: { 'content-type': 'application/json' } }
    );
  }

  return NextResponse.next();
}

// Configure which paths the proxy runs on
export const config = {
  matcher: '/api/:path*',
};
