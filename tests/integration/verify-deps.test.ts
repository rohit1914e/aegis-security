import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { db } from "@/lib/db";
import type { OsvClient, OsvRecord } from "@/lib/deps/osv";
import { runDependencyScan } from "@/lib/deps/service";
import { claimDueRechecks } from "@/lib/scheduler";
import { FILE_PATH, LAPSE_AFTER, recheckOwnership, verificationValue, verifyDomain } from "@/lib/verify";
import { startHttp, testContext, type TestServer } from "../helpers/servers";
import { makeDomain, makeWorkspace, resetDb } from "./helpers";

let web: TestServer;
let served: Record<string, string> = {};
let redirectTo: string | null = null;

beforeAll(async () => {
  web = await startHttp((req, res) => {
    if (redirectTo) {
      res.writeHead(302, { location: redirectTo });
      return res.end();
    }
    const body = served[`${req.headers.host}${req.url}`];
    if (body === undefined) {
      res.statusCode = 404;
      return res.end("not found");
    }
    res.end(body);
  });
});
afterAll(() => web.close());
beforeEach(async () => {
  await resetDb();
  served = {};
  redirectTo = null;
});

// No HTTPS server here, so the https attempt fails and verification falls back to http.
const net = () => testContext({ hosts: { "site.example.com": ["127.0.0.1"], "evil.example.net": ["127.0.0.1"] }, allow: ["127.0.0.1"], ports: { 80: web.port, 443: 1 } });

describe("ownership verification", () => {
  it("verifies by HTTP file and schedules the first scan", async () => {
    const { ws } = await makeWorkspace();
    const d = await makeDomain(ws.id, "site.example.com", { status: "PENDING", verifiedAt: null, verificationMethod: "HTTP_FILE", scanIntervalHours: 24 });
    const miss = await verifyDomain(ws.id, d.id, { net: net() });
    expect(miss).toMatchObject({ ok: false });
    expect((await db.domain.findUniqueOrThrow({ where: { id: d.id } })).status).toBe("PENDING");

    served[`site.example.com${FILE_PATH}`] = "wrong-token\n";
    expect(await verifyDomain(ws.id, d.id, { net: net() })).toMatchObject({ ok: false, reason: expect.stringMatching(/doesn't contain/) });

    served[`site.example.com${FILE_PATH}`] = `# Aegis\n${verificationValue(d.verificationToken)}\n`;
    expect(await verifyDomain(ws.id, d.id, { net: net() })).toEqual({ ok: true });
    const after = await db.domain.findUniqueOrThrow({ where: { id: d.id } });
    expect(after.status).toBe("VERIFIED");
    expect(after.verifiedAt).not.toBeNull();
    expect(after.nextScanAt).not.toBeNull();
  });

  it("won't follow a redirect to another host to find the file", async () => {
    const { ws } = await makeWorkspace();
    const d = await makeDomain(ws.id, "site.example.com", { status: "PENDING", verificationMethod: "HTTP_FILE" });
    served[`evil.example.net${FILE_PATH}`] = verificationValue(d.verificationToken);
    redirectTo = `http://evil.example.net${FILE_PATH}`;
    const r = await verifyDomain(ws.id, d.id, { net: net() });
    expect(r).toMatchObject({ ok: false, reason: expect.stringMatching(/verification must be served by the domain itself/) });
  });

  it("won't fetch the file from a private address", async () => {
    const { ws } = await makeWorkspace();
    const d = await makeDomain(ws.id, "site.example.com", { status: "PENDING", verificationMethod: "HTTP_FILE" });
    const r = await verifyDomain(ws.id, d.id, { net: testContext({ hosts: { "site.example.com": ["192.168.1.10"] }, ports: { 80: web.port } }) });
    expect(r).toMatchObject({ ok: false, reason: expect.stringMatching(/private network/) });
  });

  it("verifies by DNS TXT, joining chunked records", async () => {
    const { ws } = await makeWorkspace();
    const d = await makeDomain(ws.id, "site.example.com", { status: "PENDING", verificationMethod: "DNS_TXT" });
    const value = verificationValue(d.verificationToken);
    const asked: string[] = [];
    const resolveTxt = async (name: string) => {
      asked.push(name);
      return [["unrelated"], [value.slice(0, 10), value.slice(10)]];
    };
    expect(await verifyDomain(ws.id, d.id, { resolveTxt })).toEqual({ ok: true });
    expect(asked).toEqual(["_aegis-challenge.site.example.com"]);
    const nx = async () => Promise.reject(Object.assign(new Error("x"), { code: "ENOTFOUND" }));
    const d2 = await makeDomain(ws.id, "other.example.com", { status: "PENDING", verificationMethod: "DNS_TXT" });
    expect(await verifyDomain(ws.id, d2.id, { resolveTxt: nx })).toMatchObject({ ok: false, reason: expect.stringMatching(/No TXT record/) });
  });

  it("is scoped to the workspace", async () => {
    const a = await makeWorkspace();
    const b = await makeWorkspace();
    const theirs = await makeDomain(b.ws.id, "site.example.com", { status: "PENDING" });
    expect(await verifyDomain(a.ws.id, theirs.id, { resolveTxt: async () => [[verificationValue(theirs.verificationToken)]] })).toEqual({
      ok: false,
      reason: "Domain not found.",
    });
    expect((await db.domain.findUniqueOrThrow({ where: { id: theirs.id } })).status).toBe("PENDING");
  });

  it("lapses ownership after repeated failed re-checks and alerts once", async () => {
    const { ws } = await makeWorkspace();
    const d = await makeDomain(ws.id, "site.example.com", { verificationMethod: "DNS_TXT" });
    const failing = { resolveTxt: async () => [["v=spf1 -all"]] };
    for (let i = 1; i < LAPSE_AFTER; i++) expect(await recheckOwnership(d.id, failing)).toBe("failed");
    expect(await recheckOwnership(d.id, failing)).toBe("lapsed");
    const after = await db.domain.findUniqueOrThrow({ where: { id: d.id } });
    expect(after.status).toBe("LAPSED");
    expect(await recheckOwnership(d.id, failing)).toBe("skipped");
    expect(await db.alert.count({ where: { kind: "VERIFICATION_LAPSED" } })).toBe(1);

    // A success in between resets the counter.
    const d2 = await makeDomain(ws.id, "other.example.com", { verificationMethod: "DNS_TXT" });
    await recheckOwnership(d2.id, failing);
    await recheckOwnership(d2.id, { resolveTxt: async () => [[verificationValue(d2.verificationToken)]] });
    expect((await db.domain.findUniqueOrThrow({ where: { id: d2.id } })).verifyFailures).toBe(0);
  });

  it("claims due re-checks once across concurrent workers", async () => {
    const { ws } = await makeWorkspace();
    const old = new Date(Date.now() - 30 * 3_600_000);
    for (let i = 0; i < 5; i++) await makeDomain(ws.id, `r${i}.example.com`, { lastCheckedAt: old });
    await makeDomain(ws.id, "fresh.example.com", { lastCheckedAt: new Date() });
    const [a, b] = await Promise.all([claimDueRechecks(10), claimDueRechecks(10)]);
    expect(a.length + b.length).toBe(5);
    expect(new Set([...a, ...b]).size).toBe(5);
  });
});

describe("dependency scanning", () => {
  const record = (id: string, vector?: string): OsvRecord => ({
    id,
    summary: `${id} summary`,
    aliases: [`CVE-${id}`],
    severity: vector ? [{ type: "CVSS_V3", score: vector }] : undefined,
    affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
  });

  function fakeOsv(vulns: Record<string, string[]>) {
    let detailCalls = 0;
    const client: OsvClient = {
      queryBatch: async (pkgs) => pkgs.map((p) => vulns[`${p.name}@${p.version}`] ?? []),
      getVuln: async (id) => {
        detailCalls++;
        return record(id, id === "GHSA-crit" ? "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" : undefined);
      },
    };
    return { client, calls: () => detailCalls };
  }
  const lock = (versions: Record<string, string>) =>
    JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries(Object.entries(versions).map(([n, v]) => [`node_modules/${n}`, { version: v }])) });

  it("stores findings with severity, diffs uploads of the same project, and caches records", async () => {
    const { ws, user } = await makeWorkspace();
    const osv = fakeOsv({ "lodash@4.17.20": ["GHSA-crit", "GHSA-other"], "minimist@1.2.0": ["GHSA-min"] });

    const id1 = await runDependencyScan({ workspaceId: ws.id, project: "storefront", filename: "package-lock.json", content: lock({ lodash: "4.17.20", react: "18.0.0" }), uploadedBy: user.id }, osv.client);
    const s1 = await db.dependencyScan.findUniqueOrThrow({ where: { id: id1 }, include: { findings: true } });
    expect(s1).toMatchObject({ packageCount: 2, vulnCount: 2, newCount: 0, ecosystem: "npm" });
    const crit = s1.findings.find((f) => f.vulnId === "GHSA-crit")!;
    expect(crit).toMatchObject({ severity: "CRITICAL", cvssScore: 9.8, fixedVersions: ["4.17.21"], severitySource: "CVSS 3.1", aliases: ["CVE-GHSA-crit"] });
    expect(s1.findings.find((f) => f.vulnId === "GHSA-other")!.severity).toBe("MEDIUM");
    expect(osv.calls()).toBe(2);
    // First upload: alert on the critical one only.
    const a1 = await db.alert.findFirstOrThrow({ where: { workspaceId: ws.id, kind: "NEW_VULNERABILITY" } });
    expect(a1.title).toBe("1 serious known vulnerability in storefront");

    const id2 = await runDependencyScan({ workspaceId: ws.id, project: "storefront", filename: "package-lock.json", content: lock({ lodash: "4.17.21", minimist: "1.2.0" }), uploadedBy: user.id }, osv.client);
    const s2 = await db.dependencyScan.findUniqueOrThrow({ where: { id: id2 } });
    expect(s2).toMatchObject({ vulnCount: 1, newCount: 1, fixedCount: 2 });
    // GHSA-crit/other came from the cache; only GHSA-min was fetched.
    expect(osv.calls()).toBe(3);
    const alerts = await db.alert.findMany({ where: { workspaceId: ws.id, kind: "NEW_VULNERABILITY" }, orderBy: { createdAt: "asc" } });
    expect(alerts.map((a) => a.title)).toEqual(["1 serious known vulnerability in storefront", "1 new known vulnerability in storefront"]);

    // A different project has its own history.
    const id3 = await runDependencyScan({ workspaceId: ws.id, project: "api", filename: "package-lock.json", content: lock({ minimist: "1.2.0" }), uploadedBy: null }, osv.client);
    expect((await db.dependencyScan.findUniqueOrThrow({ where: { id: id3 } })).newCount).toBe(0);
  });

  it("stores nothing when the file can't be parsed or OSV fails", async () => {
    const { ws } = await makeWorkspace();
    await expect(runDependencyScan({ workspaceId: ws.id, project: "x", filename: "yarn.lock", content: "x", uploadedBy: null })).rejects.toThrow(/can read/);
    const down: OsvClient = { queryBatch: () => Promise.reject(new Error("OSV down")), getVuln: () => Promise.reject(new Error("no")) };
    await expect(runDependencyScan({ workspaceId: ws.id, project: "x", filename: "requirements.txt", content: "django==3.2.0", uploadedBy: null }, down)).rejects.toThrow(/OSV down/);
    expect(await db.dependencyScan.count()).toBe(0);
  });
});
