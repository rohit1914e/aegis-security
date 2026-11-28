import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { NetError, pinnedLookup, resolveAddresses, resolveAndVet } from "@/lib/net/context";
import { safeGet } from "@/lib/net/safe-request";
import { makeLeaf } from "../helpers/certs";
import { startHttp, startHttps, testContext, type TestServer } from "../helpers/servers";

// "127.0.0.1" stands in for a public address: the test context allows exactly
// that one, and every other address goes through the real production policy.
const PUBLIC_STANDIN = "127.0.0.1";

let web: TestServer;
let tlsWeb: TestServer;
let routes: Record<string, (req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => void>;

function handler(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) {
  const route = routes[req.url ?? "/"];
  if (route) return route(req, res);
  res.writeHead(200, { "content-type": "text/plain", "x-seen-host": req.headers.host ?? "" });
  res.end("hello");
}

beforeAll(async () => {
  routes = {};
  web = await startHttp(handler);
  tlsWeb = await startHttps(makeLeaf({ names: ["site.example.com"] }), handler);
});
afterAll(async () => {
  await web.close();
  await tlsWeb.close();
});

const ctxFor = (hosts: Record<string, string[] | (() => string[])>, onResolve?: (h: string) => void) =>
  testContext({ hosts, allow: [PUBLIC_STANDIN], ports: { 80: web.port, 443: tlsWeb.port }, onResolve });

async function netError(p: Promise<unknown>): Promise<NetError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(NetError);
    return e as NetError;
  }
  throw new Error("expected the request to be refused");
}

describe("safeGet: pinning and Host/SNI", () => {
  it("connects to the vetted address but sends the real hostname", async () => {
    const res = await safeGet("http://site.example.com/", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }) });
    expect(res.status).toBe(200);
    expect(res.body.toString()).toBe("hello");
    // site.example.com does not resolve to 127.0.0.1 in real DNS: reaching the
    // server at all proves the socket used the pinned address, not a fresh lookup.
    expect(res.headers["x-seen-host"]).toBe("site.example.com");
    expect(res.hops).toEqual([{ url: "http://site.example.com/", status: 200, address: PUBLIC_STANDIN }]);
  });

  it("sends SNI and Host for https and reads headers despite an untrusted certificate", async () => {
    const before = tlsWeb.requests.length;
    const res = await safeGet("https://site.example.com/", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }) });
    expect(res.status).toBe(200);
    const seen = tlsWeb.requests[before];
    expect(seen.host).toBe("site.example.com");
    expect(seen.servername).toBe("site.example.com");
  });

  it("resolves each hop exactly once, so a rebinding answer can't swap the destination mid-request", async () => {
    let calls = 0;
    const res = await safeGet("http://rebind.example.com/", {
      ctx: ctxFor({ "rebind.example.com": () => (++calls === 1 ? [PUBLIC_STANDIN] : ["169.254.169.254"]) }),
    });
    expect(res.status).toBe(200);
    expect(calls).toBe(1);
  });

  it("re-validates on a redirect hop when DNS has rebound to a private address", async () => {
    routes["/hop"] = (_req, res) => {
      res.writeHead(302, { location: "/landing" });
      res.end();
    };
    let calls = 0;
    const err = await netError(
      safeGet("http://rebind2.example.com/hop", {
        ctx: ctxFor({ "rebind2.example.com": () => (++calls === 1 ? [PUBLIC_STANDIN] : ["169.254.169.254"]) }),
      }),
    );
    expect(err.code).toBe("BLOCKED_ADDRESS");
    expect(err.message).toContain("169.254.169.254");
    expect(calls).toBe(2);
  });

  it("pinnedLookup answers both the single and the all:true lookup forms with the pinned address", async () => {
    const ctx = ctxFor({});
    const lookup = pinnedLookup(PUBLIC_STANDIN, 4, "x.example.com", ctx);
    const single = await new Promise((r) => lookup("x.example.com", { family: 0 }, (e, a, f) => r({ e, a, f })));
    expect(single).toEqual({ e: null, a: PUBLIC_STANDIN, f: 4 });
    const all = await new Promise((r) => lookup("x.example.com", { all: true }, (e, a) => r({ e, a })));
    expect(all).toEqual({ e: null, a: [{ address: PUBLIC_STANDIN, family: 4 }] });
    const blocked = pinnedLookup("10.1.2.3", 4, "x.example.com", ctx);
    const res = await new Promise<{ e: unknown }>((r) => blocked("x.example.com", {}, (e) => r({ e })));
    expect((res.e as NetError).code).toBe("BLOCKED_ADDRESS");
  });
});

describe("safeGet: address policy", () => {
  it.each([
    ["10.0.0.5"],
    ["192.168.1.1"],
    ["169.254.169.254"],
    ["::1"],
    ["fd00:ec2::254"],
    ["::ffff:169.254.169.254"],
    ["100.64.1.1"],
  ])("refuses a host that resolves to %s without connecting", async (ip) => {
    const before = web.requests.length;
    const err = await netError(safeGet("http://internal.example.com/", { ctx: ctxFor({ "internal.example.com": [ip] }) }));
    expect(err.code).toBe("BLOCKED_ADDRESS");
    expect(web.requests.length).toBe(before);
  });

  it("refuses a mixed public/private answer instead of picking the public one", async () => {
    const err = await netError(safeGet("http://mixed.example.com/", { ctx: ctxFor({ "mixed.example.com": [PUBLIC_STANDIN, "10.0.0.1"] }) }));
    expect(err.code).toBe("BLOCKED_ADDRESS");
  });

  it("refuses IP literals in the private ranges", async () => {
    for (const url of ["http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://10.0.0.1/", "http://[::ffff:7f00:2]/"]) {
      const err = await netError(safeGet(url, { ctx: ctxFor({}) }));
      expect(err.code).toBe("BLOCKED_ADDRESS");
    }
  });

  it("reports a host with no records", async () => {
    const err = await netError(safeGet("http://nothing.example.com/", { ctx: ctxFor({}) }));
    expect(err.code).toBe("NO_ADDRESS");
  });
});

describe("safeGet: URL and redirect rules", () => {
  it("refuses non-standard ports, other schemes and credentials before resolving anything", async () => {
    const resolved: string[] = [];
    const ctx = ctxFor({ "site.example.com": [PUBLIC_STANDIN] }, (h) => resolved.push(h));
    expect((await netError(safeGet("http://site.example.com:8080/", { ctx }))).code).toBe("PORT_NOT_ALLOWED");
    expect((await netError(safeGet("https://site.example.com:22/", { ctx }))).code).toBe("PORT_NOT_ALLOWED");
    expect((await netError(safeGet("ftp://site.example.com/", { ctx }))).code).toBe("PROTOCOL_NOT_ALLOWED");
    expect((await netError(safeGet("file:///etc/passwd", { ctx }))).code).toBe("PROTOCOL_NOT_ALLOWED");
    expect((await netError(safeGet("http://u:p@site.example.com/", { ctx }))).code).toBe("CREDENTIALS_IN_URL");
    expect((await netError(safeGet("not a url", { ctx }))).code).toBe("INVALID_URL");
    expect(resolved).toEqual([]);
  });

  it("follows relative and absolute redirects and records every hop", async () => {
    routes["/r1"] = (_q, s) => (s.writeHead(301, { location: "/r2" }), s.end());
    routes["/r2"] = (_q, s) => (s.writeHead(302, { location: "https://site.example.com/r3" }), s.end());
    routes["/r3"] = (_q, s) => (s.writeHead(200, { "content-type": "text/plain" }), s.end("done"));
    const res = await safeGet("http://site.example.com/r1", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }) });
    expect(res.url).toBe("https://site.example.com/r3");
    expect(res.hops.map((h) => h.status)).toEqual([301, 302, 200]);
    expect(res.body.toString()).toBe("done");
  });

  it.each([
    ["http://169.254.169.254/latest/meta-data/iam/", "BLOCKED_ADDRESS"],
    ["http://[fd00:ec2::254]/", "BLOCKED_ADDRESS"],
    ["http://site.example.com:6379/", "PORT_NOT_ALLOWED"],
    ["gopher://site.example.com/", "PROTOCOL_NOT_ALLOWED"],
    ["file:///etc/passwd", "PROTOCOL_NOT_ALLOWED"],
    ["http://admin:x@site.example.com/", "CREDENTIALS_IN_URL"],
    ["http://internal.example.com/", "BLOCKED_ADDRESS"],
  ])("refuses a redirect to %s", async (location, code) => {
    routes["/evil"] = (_q, s) => (s.writeHead(302, { location }), s.end());
    const err = await netError(
      safeGet("http://site.example.com/evil", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN], "internal.example.com": ["10.0.0.7"] }) }),
    );
    expect(err.code).toBe(code);
  });

  it("stops at the redirect limit", async () => {
    routes["/loop"] = (_q, s) => (s.writeHead(302, { location: "/loop" }), s.end());
    const err = await netError(safeGet("http://site.example.com/loop", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }), maxRedirects: 3 }));
    expect(err.code).toBe("TOO_MANY_REDIRECTS");
  });

  it("can refuse redirects that leave the starting host", async () => {
    routes["/away"] = (_q, s) => (s.writeHead(302, { location: "http://other.example.com/" }), s.end());
    const ctx = ctxFor({ "site.example.com": [PUBLIC_STANDIN], "other.example.com": [PUBLIC_STANDIN] });
    const err = await netError(safeGet("http://site.example.com/away", { ctx, sameHostOnly: true }));
    expect(err.code).toBe("CROSS_HOST_REDIRECT");
    // Same-host http -> https upgrades are still fine.
    routes["/up"] = (_q, s) => (s.writeHead(301, { location: "https://site.example.com/" }), s.end());
    expect((await safeGet("http://site.example.com/up", { ctx, sameHostOnly: true })).status).toBe(200);
  });
});

describe("safeGet: limits", () => {
  it("caps the body and stops downloading", async () => {
    routes["/big"] = (_q, s) => {
      s.writeHead(200, { "content-type": "application/octet-stream" });
      const chunk = Buffer.alloc(64 * 1024, 0x61);
      let sent = 0;
      const push = () => {
        while (sent < 4 * 1024 * 1024) {
          sent += chunk.length;
          if (!s.write(chunk)) return s.once("drain", push);
        }
        s.end();
      };
      push();
    };
    const res = await safeGet("http://site.example.com/big", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }), maxBytes: 100_000 });
    expect(res.truncated).toBe(true);
    expect(res.body.length).toBe(100_000);
  });

  it("times out a server that never answers", async () => {
    routes["/hang"] = () => {};
    const started = Date.now();
    const err = await netError(safeGet("http://site.example.com/hang", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }), timeoutMs: 400 }));
    expect(err.code).toBe("TIMEOUT");
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it("times out slow DNS", async () => {
    const ctx = ctxFor({});
    ctx.resolve = () => new Promise(() => {});
    const err = await netError(safeGet("http://slow.example.com/", { ctx, timeoutMs: 300 }));
    expect(err.code).toBe("TIMEOUT");
  });

  it("keeps Set-Cookie headers separate", async () => {
    routes["/cookies"] = (_q, s) => {
      s.setHeader("set-cookie", ["a=1; Secure; HttpOnly", "b=2; SameSite=Lax"]);
      s.end("ok");
    };
    const res = await safeGet("http://site.example.com/cookies", { ctx: ctxFor({ "site.example.com": [PUBLIC_STANDIN] }) });
    expect(res.setCookies).toEqual(["a=1; Secure; HttpOnly", "b=2; SameSite=Lax"]);
  });
});

describe("resolveAddresses / resolveAndVet", () => {
  const fake = (a: () => Promise<string[]>, aaaa: () => Promise<string[]>) => ({ resolve4: a, resolve6: aaaa }) as never;
  const codeErr = (code: string) => Object.assign(new Error(code), { code });

  it("merges A and AAAA and treats a missing family as empty", async () => {
    expect(await resolveAddresses("x.example.com", fake(async () => ["93.184.215.14"], async () => Promise.reject(codeErr("ENODATA"))))).toEqual([
      "93.184.215.14",
    ]);
    expect(await resolveAddresses("x.example.com", fake(async () => ["1.1.1.1"], async () => ["2606:4700::1"]))).toEqual(["1.1.1.1", "2606:4700::1"]);
  });

  it("fails when both families error", async () => {
    await expect(resolveAddresses("x.example.com", fake(() => Promise.reject(codeErr("ETIMEOUT")), () => Promise.reject(codeErr("ESERVFAIL"))))).rejects.toMatchObject({
      code: "DNS_FAILED",
    });
  });

  it("prefers an IPv4 address to pin", async () => {
    const ctx = testContext({ hosts: { "d.example.com": ["2606:4700::1", "1.1.1.1"] } });
    expect(await resolveAndVet("d.example.com", ctx)).toMatchObject({ pinned: "1.1.1.1", family: 4 });
  });
});
