import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { STANDARD_PORTS, type NetContext } from "@/lib/net/context";
import { checkAddress } from "@/lib/net/ip-policy";
import type { Pem } from "./certs";

export type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;

export type TestServer = { port: number; host: string; requests: { host?: string; path?: string; remote?: string; servername?: string }[]; close(): Promise<void> };

function track(server: http.Server | https.Server, host: string, handler: Handler): Promise<TestServer> {
  const requests: TestServer["requests"] = [];
  server.on("request", (req: http.IncomingMessage, res: http.ServerResponse) => {
    const sock = req.socket as import("node:tls").TLSSocket;
    requests.push({ host: req.headers.host, path: req.url, remote: req.socket.localAddress, servername: (sock as { servername?: string }).servername });
    handler(req, res);
  });
  return new Promise((resolve) => {
    server.listen(0, host, () => {
      const port = (server.address() as AddressInfo).port;
      resolve({
        port,
        host,
        requests,
        close: () =>
          new Promise<void>((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

export function startHttp(handler: Handler, host = "127.0.0.1") {
  return track(http.createServer(), host, handler);
}

export function startHttps(pem: Pem, handler: Handler, host = "127.0.0.1", extra: https.ServerOptions = {}) {
  return track(https.createServer({ key: pem.key, cert: pem.cert, ...extra }), host, handler);
}

/**
 * A NetContext for tests: names in `hosts` resolve to the given addresses,
 * `allow` lists the addresses treated as "public" (everything else goes through
 * the real production policy), and logical ports 80/443 dial the test servers.
 */
export function testContext(opts: {
  hosts: Record<string, string[] | (() => string[])>;
  allow?: string[];
  ports?: { 80?: number; 443?: number };
  ca?: string[];
  onResolve?: (host: string) => void;
}): NetContext {
  const allow = new Set(opts.allow ?? []);
  return {
    resolve: async (h) => {
      opts.onResolve?.(h);
      const entry = opts.hosts[h];
      if (!entry) return [];
      return typeof entry === "function" ? entry() : entry;
    },
    checkAddress: (address) => (allow.has(address) ? { allowed: true, address } : checkAddress(address)),
    allowedPorts: STANDARD_PORTS,
    dialPort: (port) => (port === 80 ? (opts.ports?.[80] ?? port) : port === 443 ? (opts.ports?.[443] ?? port) : port),
    ca: opts.ca,
  };
}
