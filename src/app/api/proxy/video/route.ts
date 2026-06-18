import { NextRequest, NextResponse } from "next/server"; 
import https from "https";
import http from "http";

export const dynamic = 'force-dynamic'; // Prevent static optimization

// Custom agent to ignore SSL issues
const agent = new https.Agent({
  rejectUnauthorized: false
});

// Cache storage for parsed text-based responses (HLS playlists and Subtitles)
interface CacheEntry {
  content: string;
  contentType: string;
  statusCode: number;
  headers: Record<string, string>;
  expiresAt: number;
}

const proxyCache = new Map<string, CacheEntry>();
let lastCachePrune = Date.now();
const CACHE_PRUNE_INTERVAL = 10 * 60 * 1000; // Prune every 10 minutes

function pruneCache() {
  const now = Date.now();
  for (const [key, entry] of proxyCache.entries()) {
    if (now > entry.expiresAt) {
      proxyCache.delete(key);
    }
  }
  lastCachePrune = now;
}

// Allowed domains whitelist for video streaming CDNs to prevent SSRF
const ALLOWED_DOMAINS = [
  "dramaboxdb.com",
  "netshort.com",
  "farsunpteltd.com",
  "wsrv.nl",
  "sansekai.my.id",
  "byteoversea.com",
  "ibytedtos.com",
  "snssdk.com",
  "goodshort.com",
  "shortmax.com",
  "freereels.com",
];

// Helper: Fetch stream with redirect handling
function fetchStream(url: string, headers: any, redirectCount = 5): Promise<{ res: http.IncomingMessage; url: string }> {
  return new Promise((resolve, reject) => {
    if (redirectCount <= 0) return reject(new Error("Too many redirects"));

    const isHttp = url.startsWith("http:");
    const requestModule = isHttp ? http : https;
    
    const options = {
        headers: headers,
        agent: isHttp ? undefined : agent,
        rejectUnauthorized: false, 
        method: 'GET'
    };

    const req = requestModule.request(url, options, (res) => {
        if (res.statusCode && [301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
             const newUrl = new URL(res.headers.location, url).href;
             res.resume(); 
             return resolve(fetchStream(newUrl, headers, redirectCount - 1));
        }
        resolve({ res, url });
    });

    req.on('error', (e) => reject(e));
    req.end();
  });
}

// Helper: Consume stream to buffer (for rewriting text) with maximum size limit (DoS protection)
const MAX_BUFFER_SIZE = 5 * 1024 * 1024; // 5 MB max buffer size for text files
function streamToBuffer(stream: http.IncomingMessage): Promise<Buffer> {
    return new Promise((resolve, reject) => {
        const chunks: any[] = [];
        let totalLength = 0;
        stream.on('data', (c) => {
            totalLength += c.length;
            if (totalLength > MAX_BUFFER_SIZE) {
                stream.destroy();
                reject(new Error("Stream size limit exceeded"));
                return;
            }
            chunks.push(c);
        });
        stream.on('end', () => resolve(Buffer.concat(chunks)));
        stream.on('error', reject);
    });
}

// Helper: Convert Node stream to Web ReadableStream (for streaming response)
function nodeToWebStream(nodeStream: http.IncomingMessage): ReadableStream {
    let isClosed = false;
    
    return new ReadableStream({
        start(controller) {
            const safeClose = () => {
                if (!isClosed) {
                    isClosed = true;
                    try {
                        controller.close();
                    } catch (e) {
                        // Controller already closed, ignore
                    }
                }
            };
            
            const safeError = (err: Error) => {
                if (!isClosed) {
                    isClosed = true;
                    try {
                        controller.error(err);
                    } catch (e) {
                        // Controller already closed, ignore
                    }
                }
            };
            
            nodeStream.on('data', (chunk) => {
                if (!isClosed) {
                    try {
                        controller.enqueue(chunk);
                    } catch (e) {
                        // Controller closed (client disconnected), cleanup
                        isClosed = true;
                        nodeStream.destroy();
                    }
                }
            });
            
            nodeStream.on('end', safeClose);
            nodeStream.on('error', safeError);
            nodeStream.on('close', safeClose); // Handle abrupt close
        },
        cancel() {
            // Called when the consumer cancels the stream (e.g., client disconnects)
            isClosed = true;
            nodeStream.destroy();
        }
    });
}

export async function GET(req: NextRequest) {
  const urlParams = req.nextUrl.searchParams;
  const url = urlParams.get("url");
  const refererParam = urlParams.get("referer");

  if (!url) {
    return new NextResponse("Missing URL parameter", { status: 400 });
  }

  // 1. SSRF URL Validation
  try {
    const parsedUrl = new URL(url);
    const hostname = parsedUrl.hostname.toLowerCase();
    
    // Block local, private class IPs, or metadata endpoints
    if (
      hostname === "localhost" || 
      hostname === "127.0.0.1" || 
      hostname === "::1" || 
      hostname.startsWith("192.168.") || 
      hostname.startsWith("10.") || 
      hostname.startsWith("172.16.") || 
      hostname.startsWith("169.254.")
    ) {
      return new NextResponse("Forbidden: Local or private addresses are not allowed", { status: 403 });
    }

    // Whitelist check
    const isAllowed = ALLOWED_DOMAINS.some(domain => 
      hostname === domain || hostname.endsWith("." + domain)
    );

    if (!isAllowed) {
      return new NextResponse("Forbidden: Target domain not whitelisted", { status: 403 });
    }
  } catch (e) {
    return new NextResponse("Invalid URL parameter", { status: 400 });
  }

  // 2. Lazy Cache Pruning
  if (Date.now() - lastCachePrune > CACHE_PRUNE_INTERVAL) {
    pruneCache();
  }

  const range = req.headers.get("range");
  const cacheKey = `${url}_range:${range || "none"}_sub:${urlParams.get("sub") || "none"}_type:${urlParams.get("type") || "none"}`;

  // 3. Retrieve from Cache if present
  if (proxyCache.has(cacheKey)) {
    const cached = proxyCache.get(cacheKey)!;
    if (Date.now() < cached.expiresAt) {
      const responseHeaders = new Headers();
      for (const [key, value] of Object.entries(cached.headers)) {
        responseHeaders.set(key, value);
      }
      responseHeaders.set("X-Cache", "HIT");
      return new NextResponse(cached.content, {
        status: cached.statusCode,
        headers: responseHeaders,
      });
    } else {
      proxyCache.delete(cacheKey);
    }
  }

  try {
    const headers: any = {
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Accept": "*/*",
      "Referer": refererParam || new URL(url).origin + "/", 
      // NOTE: Do NOT send Origin header - video CDN returns 403 if Origin doesn't match their whitelist
    };

    if (range) {
      headers["Range"] = range;
    }

    // 4. Start upstream request
    const { res: upstreamRes, url: finalUrl } = await fetchStream(url, headers);

    if ((upstreamRes.statusCode || 500) >= 400) {
       console.error(`Proxy fetch failed for ${url}: ${upstreamRes.statusCode}`);
       return new NextResponse(`Upstream Error: ${upstreamRes.statusMessage}`, { status: upstreamRes.statusCode });
    }

    const contentType = (upstreamRes.headers['content-type'] || "").toLowerCase();
    const lowUrl = finalUrl.toLowerCase();
    
    // Identify Type
    const isM3u8 = contentType.includes("application/vnd.apple.mpegurl") || 
                   contentType.includes("application/x-mpegurl") ||
                   lowUrl.includes(".m3u8");
                   
    const isVtt = contentType.includes("text/vtt") || lowUrl.endsWith(".vtt") || lowUrl.endsWith(".srt") || urlParams.get("type") === "sub";

    // 5. IF BINARY (MP4, TS, etc) -> STREAM DIRECTLY (DO NOT CACHE IN MEMORY)
    if (!isM3u8 && !isVtt && (lowUrl.includes(".mp4") || lowUrl.includes(".ts") || contentType.includes("video/"))) {
        const stream = nodeToWebStream(upstreamRes);
        
        const responseHeaders = new Headers();
        responseHeaders.set("Content-Type", contentType || "video/mp4");
        responseHeaders.set("Access-Control-Allow-Origin", "*");
        responseHeaders.set("Accept-Ranges", "bytes");
        responseHeaders.set("X-Cache", "MISS");
        
        if (upstreamRes.headers['content-length']) {
            responseHeaders.set("Content-Length", upstreamRes.headers['content-length']);
        }
        if (upstreamRes.headers['content-range']) {
            responseHeaders.set("Content-Range", upstreamRes.headers['content-range']);
        }

        return new NextResponse(stream as any, {
            status: upstreamRes.statusCode || 200,
            statusText: upstreamRes.statusMessage,
            headers: responseHeaders
        });
    }

    // 6. IF TEXT/HLS/SUBTITLE -> BUFFER, REWRITE, AND CACHE
    const buffer = await streamToBuffer(upstreamRes);
    const decoder = new TextDecoder();
    
    // Double check content (sometimes headers lie)
    const firstChunk = decoder.decode(buffer.slice(0, 100)); 
    const isM3u8Content = firstChunk.includes("#EXTM3U");
    
    // DETERMINE VALID ORIGIN for rewrites
    const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
    const proto = req.headers.get("x-forwarded-proto") || "https"; 
    const origin = `${proto}://${host}`;

    if (isM3u8 || isM3u8Content) {
        const text = decoder.decode(buffer);
        const baseUrl = new URL(finalUrl); 

        const subUrl = urlParams.get("sub");
        const isMasterPlaylist = text.includes("#EXT-X-STREAM-INF");

        let rewritten = text.split(/\r?\n/).map(line => {
            const trimmed = line.trim();
            if (!trimmed) return line;

            const createProxyUrl = (targetUrl: string) => {
                let base = `${origin}/api/proxy/video?url=${encodeURIComponent(targetUrl)}`;
                if (refererParam) base += `&referer=${encodeURIComponent(refererParam)}`;
                return base;
            };

            if (trimmed.startsWith('#')) {
                return line.replace(/URI="([^"]+)"/g, (match, uri) => {
                    try {
                        const absoluteUrl = new URL(uri, baseUrl.href).href;
                        return `URI="${createProxyUrl(absoluteUrl)}"`;
                    } catch (e) { return match; }
                });
            }
            
            try {
                const absoluteUrl = new URL(trimmed, baseUrl.href).href;
                return createProxyUrl(absoluteUrl);
            } catch (e) { return line; }
        }).join('\n');

        if (isMasterPlaylist && subUrl) {
            let proxiedSubUrl = `${origin}/api/proxy/video?url=${encodeURIComponent(subUrl)}`;
            if (refererParam) proxiedSubUrl += `&referer=${encodeURIComponent(refererParam)}`;
            
            const mediaLine = `#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="Indonesia",DEFAULT=YES,AUTOSELECT=YES,LANGUAGE="id",URI="${proxiedSubUrl}"`;
            rewritten = rewritten.replace("#EXTM3U", "#EXTM3U\n" + mediaLine);
            rewritten = rewritten.replace(/#EXT-X-STREAM-INF:(.*)/g, (match, attrs) => {
                if (attrs.includes("SUBTITLES=")) return match; 
                return `#EXT-X-STREAM-INF:${attrs},SUBTITLES="subs"`;
            });
        }

        // Cache rewritten playlist for 5 minutes
        const ttl = 5 * 60 * 1000;
        proxyCache.set(cacheKey, {
            content: rewritten,
            contentType: "application/vnd.apple.mpegurl",
            statusCode: 200,
            headers: {
                "Content-Type": "application/vnd.apple.mpegurl",
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=300",
            },
            expiresAt: Date.now() + ttl
        });

        return new NextResponse(rewritten, {
            status: 200,
            headers: {
                "Content-Type": "application/vnd.apple.mpegurl",
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=300",
                "X-Cache": "MISS"
            }
        });
    }

    // VTT/SRT Subtitles Logic
    if (isVtt || lowUrl.endsWith(".srt") || urlParams.get("type") === "sub") {
       let vttContent = decoder.decode(buffer);
       const isSrt = lowUrl.includes(".srt") || urlParams.get("type") === "sub";
       
       if (isSrt && !firstChunk.includes("WEBVTT")) {
           vttContent = vttContent.replace(/\r\n/g, '\n')
                        .replace(/(\d{2}:\d{2}:\d{2}),(\d{3})/g, '$1.$2');
           vttContent = "WEBVTT\n\n" + vttContent;
       }
       
       vttContent = vttContent.replace(
           /((?:\d{2}:)?\d{2}:\d{2}\.\d{3} --> (?:\d{2}:)?\d{2}:\d{2}\.\d{3})(.*)/g, 
           (match, time, rest) => rest.includes("line:") ? match : `${time} line:75%${rest}`
       );

       // Cache VTT content for 30 minutes
       const ttl = 30 * 60 * 1000;
       proxyCache.set(cacheKey, {
           content: vttContent,
           contentType: "text/vtt",
           statusCode: 200,
           headers: {
               "Content-Type": "text/vtt",
               "Access-Control-Allow-Origin": "*",
               "Cache-Control": "public, max-age=1800",
           },
           expiresAt: Date.now() + ttl
       });

       return new NextResponse(vttContent, {
         status: 200,
         headers: {
           "Content-Type": "text/vtt",
           "Access-Control-Allow-Origin": "*",
           "Cache-Control": "public, max-age=1800",
           "X-Cache": "MISS"
         }
       });
    }

    // FALLBACK: Just return buffered content (e.g. small unknown files)
    return new NextResponse(buffer as any, {
        status: upstreamRes.statusCode || 200,
        headers: {
            "Content-Type": contentType,
            "Access-Control-Allow-Origin": "*",
            "X-Cache": "MISS"
        }
    });

  } catch (error) {
    console.error("Proxy error:", error);
    return new NextResponse("Internal Server Error", { status: 500 });
  }
}
