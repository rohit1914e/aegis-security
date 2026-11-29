import type { IncomingMessage, ServerResponse } from "node:http";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { DnsLookups } from "@/lib/checks/dns";
import { db } from "@/lib/db";
import { executeScan, ScanRefused, startScan } from "@/lib/scan/run";
import { claimDueScans, failStaleScans, tick } from "@/lib/scheduler";
import { makeCa, makeLeaf } from "../helpers/certs";
import { startHttp, startHttps, testContext, type TestServer } from "../helpers/servers";
import { makeDomain, makeWorkspace, resetDb } from "./helpers";

const HOST = "shop.example.com";
const ca = makeCa();
let https: TestServer;
let http: TestServer;
let profile: "hardened" | "weak" = "hardened";

const HARDENED = {
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=()",
};

function site(req: IncomingMessage, res: ServerResponse) {
  if (profile === "hardened") {
    for (const [k, v] of Object.entries(HARDENED)) res.setHeader(k, v);
    res.setHeader("set-cookie", "sid=s3cr3t-session-value; Secure; HttpOnly; SameSite=Lax");
  } else {
    res.setHeader("x-powered-by", "Express");
    res.setHeader("set-cookie", "sid=s3cr3t-session-value; Path=/");
  }
  res.end(`<html>${req.url}</html>`);
}

const dns: DnsLookups = {
  resolveTxt: async (n) => (n === HOST ? [["v=spf1 -all"]] : n === `_dmarc.${HOST}` ? [["v=DMARC1; p=reject"]] : Promise.reject(Object.assign(new Error(), { code: "ENODATA" }))),
  resolveCaa: async (n) => (n === "example.com" ? [{ critical: 0, issue: "letsencrypt.org" }] : Promise.reject(Object.assign(new Error(), { code: "ENODATA" }))),
  resolveMx: async () => [],
  query: async () => ({ id: 1, rcode: 0, authenticated: true, truncated: false, answers: [{ name: "example.com", type: 43, ttl: 1, data: Buffer.alloc(4) }] }),
};

let deps: { net: ReturnType<typeof testContext>; dns: DnsLookups };

beforeAll(async () => {
  https = await startHttps({ ...makeLeaf({ names: [HOST], ca, days: 6 }) }, site);
  http = await startHttp((_q, res) => {
    res.writeHead(301, { location: `https://${HOST}/` });
    res.end();
  });
  deps = { net: testContext({ hosts: { [HOST]: ["127.0.0.1"] }, allow: ["127.0.0.1"], ports: { 80: http.port, 443: https.port }, ca: [ca.cert] }), dns };
});
afterAll(async () => {
  await https.close();
  await http.close();
});
beforeEach(async () => {
  await resetDb();
  profile = "hardened";
});

describe("scan pipeline (real checks against local servers, real PostgreSQL)", () => {
  it("scans, scores, stores evidence, then diffs a regression and alerts on it", async () => {
    const { ws, user } = await makeWorkspace();
    const domain = await makeDomain(ws.id, HOST);

    const first = await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL", requestedBy: user.id });
    expect(await executeScan(first, deps)).toBe("COMPLETED");
    const s1 = await db.scan.findUniqueOrThrow({ where: { id: first }, include: { findings: true } });
    expect(s1.status).toBe("COMPLETED");
    // The certificate expires in 6 days: the only real problem with the hardened site
    // (the mocked DNS has no MX, which is informational).
    expect(s1.findings.map((f) => f.key).sort()).toEqual(["dns.mx.none", "tls.cert.expires-7d"]);
    expect(s1.certDaysLeft).toBeLessThanOrEqual(6);
    expect(s1.score).toBe(85);
    expect(s1.grade).toBe("B");
    const obs = s1.observations as { https: { ok: boolean; setCookies: string[] }; tls: { ok: boolean; authorized: boolean } };
    expect(obs.tls.authorized).toBe(true);
    // Cookie values are never stored.
    expect(JSON.stringify(s1.observations)).not.toContain("s3cr3t-session-value");
    expect(obs.https.setCookies[0]).toMatch(/^sid=…; Secure; HttpOnly/);

    const alerts1 = await db.alert.findMany({ where: { workspaceId: ws.id } });
    expect(alerts1.map((a) => a.kind)).toEqual(["CERT_EXPIRING"]);
    const outbox = await db.emailMessage.findMany({ where: { workspaceId: ws.id } });
    expect(outbox).toHaveLength(1);
    expect(outbox[0]).toMatchObject({ status: "LOGGED", to: user.email });

    profile = "weak";
    const second = await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL" });
    await executeScan(second, deps);
    const s2 = await db.scan.findUniqueOrThrow({ where: { id: second }, include: { findings: true } });
    expect(s2.previousScanId).toBe(first);
    expect(s2.score!).toBeLessThan(s1.score!);
    expect(s2.newCount).toBeGreaterThanOrEqual(6);
    expect(s2.fixedCount).toBe(0);
    // A finding that persisted keeps the time it was first seen, for time-to-fix analytics.
    const cert1 = s1.findings.find((f) => f.key === "tls.cert.expires-7d")!;
    expect(s2.findings.find((f) => f.key === "tls.cert.expires-7d")!.firstSeenAt).toEqual(cert1.firstSeenAt);

    const kinds = (await db.alert.findMany({ where: { workspaceId: ws.id }, orderBy: { createdAt: "asc" } })).map((a) => a.kind);
    // The certificate alert is not repeated for the same certificate and threshold.
    expect(kinds.filter((k) => k === "CERT_EXPIRING")).toHaveLength(1);
    expect(kinds).toEqual(expect.arrayContaining(["HEADER_REMOVED", "SCORE_DROP"]));

    profile = "hardened";
    const third = await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL" });
    await executeScan(third, deps);
    const s3 = await db.scan.findUniqueOrThrow({ where: { id: third } });
    expect(s3.fixedCount).toBe(s2.newCount);
    expect(s3.newCount).toBe(0);
  });

  it("refuses unverified, lapsed and other workspaces' domains", async () => {
    const a = await makeWorkspace();
    const b = await makeWorkspace();
    const pending = await makeDomain(a.ws.id, "pending.example.com", { status: "PENDING", verifiedAt: null });
    const lapsed = await makeDomain(a.ws.id, "lapsed.example.com", { status: "LAPSED" });
    const theirs = await makeDomain(b.ws.id, HOST);
    await expect(startScan({ workspaceId: a.ws.id, domainId: pending.id, trigger: "MANUAL" })).rejects.toThrow(/Verify that you own/);
    await expect(startScan({ workspaceId: a.ws.id, domainId: lapsed.id, trigger: "MANUAL" })).rejects.toBeInstanceOf(ScanRefused);
    await expect(startScan({ workspaceId: a.ws.id, domainId: theirs.id, trigger: "MANUAL" })).rejects.toThrow(/not found/);
    expect(await db.scan.count()).toBe(0);
  });

  it("allows only one running scan per domain, even under concurrent starts", async () => {
    const { ws } = await makeWorkspace();
    const domain = await makeDomain(ws.id, HOST);
    const results = await Promise.allSettled(Array.from({ length: 8 }, () => startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL" })));
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(results.filter((r) => r.status === "rejected").every((r) => (r as PromiseRejectedResult).reason instanceof ScanRefused)).toBe(true);
    expect(await db.scan.count({ where: { status: "RUNNING" } })).toBe(1);
  });

  it("fails the scan, without connecting, when a verified domain now resolves to a private address", async () => {
    const { ws } = await makeWorkspace();
    const domain = await makeDomain(ws.id, "rebound.example.com");
    const before = https.requests.length;
    const id = await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "SCHEDULED" });
    const r = await executeScan(id, { net: testContext({ hosts: { "rebound.example.com": ["169.254.169.254"] } }), dns });
    expect(r).toBe("FAILED");
    const scan = await db.scan.findUniqueOrThrow({ where: { id } });
    expect(scan.error).toMatch(/169\.254\.169\.254.*link-local/);
    expect(https.requests.length).toBe(before);
    // Scheduled failures raise an alert.
    expect((await db.alert.findFirstOrThrow({ where: { workspaceId: ws.id } })).kind).toBe("SCAN_FAILED");
  });

  it("won't complete a scan whose domain lost verification mid-flight", async () => {
    const { ws } = await makeWorkspace();
    const domain = await makeDomain(ws.id, HOST);
    const id = await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL" });
    await db.domain.update({ where: { id: domain.id }, data: { status: "LAPSED" } });
    expect(await executeScan(id, deps)).toBe("FAILED");
    expect(await db.finding.count()).toBe(0);
  });
});

describe("scheduler", () => {
  it("claims due domains exactly once across concurrent workers", async () => {
    const { ws } = await makeWorkspace();
    const past = new Date(Date.now() - 60_000);
    for (let i = 0; i < 6; i++) await makeDomain(ws.id, `s${i}.example.com`, { scanIntervalHours: 24, nextScanAt: past });
    await makeDomain(ws.id, "later.example.com", { scanIntervalHours: 24, nextScanAt: new Date(Date.now() + 3_600_000) });
    await makeDomain(ws.id, "manual.example.com", { scanIntervalHours: null, nextScanAt: null });
    await makeDomain(ws.id, "unverified.example.com", { status: "PENDING", scanIntervalHours: 24, nextScanAt: past });

    const [a, b, c] = await Promise.all([claimDueScans(4), claimDueScans(4), claimDueScans(4)]);
    const all = [...a, ...b, ...c];
    expect(all).toHaveLength(6);
    expect(new Set(all).size).toBe(6);
    const scans = await db.scan.findMany({ include: { domain: true } });
    expect(new Set(scans.map((s) => s.domain.hostname))).toEqual(new Set(Array.from({ length: 6 }, (_, i) => `s${i}.example.com`)));
    expect(scans.every((s) => s.trigger === "SCHEDULED")).toBe(true);
    // Next run pushed one interval ahead.
    const d = await db.domain.findFirstOrThrow({ where: { hostname: "s0.example.com" } });
    expect(d.nextScanAt!.getTime()).toBeGreaterThan(Date.now() + 23 * 3_600_000);
    expect(await claimDueScans(10)).toEqual([]);
  });

  it("doesn't double up on a domain that already has a manual scan running", async () => {
    const { ws } = await makeWorkspace();
    const domain = await makeDomain(ws.id, HOST, { scanIntervalHours: 6, nextScanAt: new Date(Date.now() - 1000) });
    await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL" });
    expect(await claimDueScans(5)).toEqual([]);
    expect(await db.scan.count()).toBe(1);
  });

  it("fails scans left running by a crashed worker, and a late finish can't resurrect them", async () => {
    const { ws } = await makeWorkspace();
    const domain = await makeDomain(ws.id, HOST);
    const id = await startScan({ workspaceId: ws.id, domainId: domain.id, trigger: "MANUAL" });
    await db.scan.update({ where: { id }, data: { startedAt: new Date(Date.now() - 20 * 60_000) } });
    expect(await failStaleScans()).toBe(1);
    expect(await executeScan(id, deps)).toBe("SKIPPED");
    expect((await db.scan.findUniqueOrThrow({ where: { id } })).status).toBe("FAILED");
  });

  it("runs due scans end to end in one tick", async () => {
    const { ws } = await makeWorkspace();
    await makeDomain(ws.id, HOST, { scanIntervalHours: 24, nextScanAt: new Date(Date.now() - 1000) });
    const r = await tick({ scanDeps: deps });
    expect(r.scans).toEqual({ COMPLETED: 1 });
    expect(await db.scan.count({ where: { status: "COMPLETED" } })).toBe(1);
  });
});
