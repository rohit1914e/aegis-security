import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { NetError, pinnedLookup, resolveAndVet, type NetContext } from "@/lib/net/context";

export type Hop = { url: string; status: number; address: string };

export type SafeResponse = {
  url: string;
  status: number;
  /** Lowercased header names; repeated headers joined with ", " (except set-cookie). */
  headers: Record<string, string>;
  setCookies: string[];
  body: Buffer;
  truncated: boolean;
  hops: Hop[];
};

export type SafeRequestOptions = {
  ctx: NetContext;
  maxRedirects?: number;
  /** Whole request, every hop included. */
  timeoutMs?: number;
  maxBytes?: number;
  /** Refuse redirects that leave the starting hostname (ownership verification). */
  sameHostOnly?: boolean;
  userAgent?: string;
};

export const DEFAULT_UA = "AegisSecurityScanner/1.0 (+owner-verified scan)";

/**
 * A GET that can't be pointed at internal infrastructure:
 *  - http/https only, no credentials in the URL, logical ports 80/443 only;
 *  - DNS resolved once per hop and every answer vetted (see resolveAndVet);
 *  - the socket is pinned to that address through a custom lookup, while the
 *    Host header and TLS SNI still carry the real hostname;
 *  - redirects are followed by hand, and each hop is re-validated from scratch;
 *  - a hard deadline and a body size cap (the rest is discarded, not buffered).
 */
export async function safeGet(startUrl: string, opts: SafeRequestOptions): Promise<SafeResponse> {
  const { ctx, maxRedirects = 5, timeoutMs = 10_000, maxBytes = 512 * 1024, sameHostOnly = false } = opts;
  const deadline = Date.now() + timeoutMs;
  const hops: Hop[] = [];
  let current = parseTarget(startUrl, ctx);
  const startHost = current.hostname;

  for (let hop = 0; ; hop++) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new NetError("TIMEOUT", `Timed out after ${timeoutMs} ms`);
    const { pinned, family } = await withDeadline(resolveAndVet(current.hostname, ctx), remaining, timeoutMs);
    const res = await requestOnce(current, pinned, family, ctx, deadline - Date.now(), maxBytes, opts.userAgent ?? DEFAULT_UA, timeoutMs);
    hops.push({ url: current.url.toString(), status: res.status, address: pinned });

    const location = res.headers["location"];
    if (res.status >= 300 && res.status < 400 && location) {
      if (hop >= maxRedirects) throw new NetError("TOO_MANY_REDIRECTS", `Stopped after ${maxRedirects} redirects`);
      let nextUrl: string;
      try {
        nextUrl = new URL(location, current.url).toString();
      } catch {
        throw new NetError("INVALID_URL", `Redirect to an invalid URL: ${location.slice(0, 200)}`);
      }
      const next = parseTarget(nextUrl, ctx);
      if (sameHostOnly && next.hostname !== startHost) {
        throw new NetError("CROSS_HOST_REDIRECT", `Redirected from ${startHost} to ${next.hostname}; verification must be served by the domain itself`);
      }
      current = next;
      continue;
    }
    return { ...res, url: current.url.toString(), hops };
  }
}

type Target = { url: URL; hostname: string; port: number; secure: boolean };

export function parseTarget(raw: string, ctx: NetContext): Target {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new NetError("INVALID_URL", `Not a valid URL: ${raw.slice(0, 200)}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new NetError("PROTOCOL_NOT_ALLOWED", `Only http and https are allowed, not ${url.protocol}`);
  }
  if (url.username || url.password) throw new NetError("CREDENTIALS_IN_URL", "URLs with credentials are not followed");
  const secure = url.protocol === "https:";
  const port = url.port ? Number(url.port) : secure ? 443 : 80;
  if (!ctx.allowedPorts.has(port)) throw new NetError("PORT_NOT_ALLOWED", `Port ${port} is not allowed; only 80 and 443 are scanned`);
  const hostname = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  return { url, hostname, port, secure };
}

function requestOnce(
  t: Target,
  pinned: string,
  family: 4 | 6,
  ctx: NetContext,
  remainingMs: number,
  maxBytes: number,
  userAgent: string,
  totalMs: number,
): Promise<Omit<SafeResponse, "url" | "hops">> {
  return new Promise((resolve, reject) => {
    // URL.host already omits the default port, so this is exactly what a browser sends.
    const hostHeader = t.url.host;
    const options: https.RequestOptions = {
      method: "GET",
      host: t.hostname,
      port: ctx.dialPort(t.port, t.hostname),
      path: `${t.url.pathname}${t.url.search}`,
      headers: {
        Host: hostHeader,
        "User-Agent": userAgent,
        Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Encoding": "identity",
        Connection: "close",
      },
      lookup: pinnedLookup(pinned, family, t.hostname, ctx) as unknown as http.RequestOptions["lookup"],
      agent: false,
      // Certificate problems are reported by the TLS check; headers are still worth reading.
      rejectUnauthorized: false,
      ...(t.secure && isIP(t.hostname) === 0 ? { servername: t.hostname } : {}),
      ...(t.secure && ctx.ca ? { ca: ctx.ca } : {}),
    };
    const req = (t.secure ? https : http).request(options, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let truncated = false;
      const headers: Record<string, string> = {};
      const setCookies: string[] = [];
      for (const [name, value] of Object.entries(res.headers)) {
        if (value === undefined) continue;
        if (name === "set-cookie") setCookies.push(...(Array.isArray(value) ? value : [value]));
        else headers[name] = Array.isArray(value) ? value.join(", ") : value;
      }
      const finish = () => {
        clearTimeout(timer);
        resolve({ status: res.statusCode ?? 0, headers, setCookies, body: Buffer.concat(chunks), truncated });
      };
      res.on("data", (chunk: Buffer) => {
        if (truncated) return;
        if (size + chunk.length > maxBytes) {
          chunks.push(chunk.subarray(0, maxBytes - size));
          size = maxBytes;
          truncated = true;
          // Stop downloading; we have what we need.
          res.destroy();
          finish();
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
      });
      res.on("end", () => !truncated && finish());
      res.on("error", (e) => !truncated && fail(e));
    });
    const timer = setTimeout(() => req.destroy(new NetError("TIMEOUT", `Timed out after ${totalMs} ms`)), Math.max(1, remainingMs));
    const fail = (e: Error) => {
      clearTimeout(timer);
      reject(e instanceof NetError ? e : new NetError("CONNECTION_FAILED", `Couldn't fetch ${t.url.origin}: ${e.message}`));
    };
    req.on("error", fail);
    req.end();
  });
}

async function withDeadline<T>(p: Promise<T>, ms: number, totalMs: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new NetError("TIMEOUT", `Timed out after ${totalMs} ms`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}
