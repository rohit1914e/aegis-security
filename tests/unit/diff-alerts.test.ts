import { describe, expect, it } from "vitest";
import { alertsForScan, diffFindings } from "@/lib/scan/diff";
import { goodTls, observations } from "../helpers/observations";

const f = (key: string, severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO" = "MEDIUM") => ({ key, severity, title: `Title ${key}` });
const base = { workspaceId: "w1", domainId: "d1", hostname: "shop.example.com" };
const leafDays = (daysLeft: number, fingerprint256 = "FP1") => {
  const t = goodTls() as Extract<ReturnType<typeof goodTls>, { ok: true }>;
  return observations({ tls: { ...t, leaf: { ...t.leaf, daysLeft, fingerprint256 } } });
};

describe("diffFindings", () => {
  it("splits findings into added, fixed and kept by key", () => {
    const d = diffFindings([f("a"), f("b")], [f("b"), f("c")]);
    expect(d.added.map((x) => x.key)).toEqual(["c"]);
    expect(d.fixed.map((x) => x.key)).toEqual(["a"]);
    expect(d.kept.map((x) => x.key)).toEqual(["b"]);
  });

  it("treats everything as a baseline on the first scan", () => {
    expect(diffFindings(null, [f("a")])).toEqual({ added: [], fixed: [], kept: [f("a")] });
  });
});

describe("alertsForScan", () => {
  const run = (prev: { score: number; grade: string } | null, before: ReturnType<typeof f>[] | null, now: ReturnType<typeof f>[], o = observations(), score = 90, grade = "A") =>
    alertsForScan({ ...base, scan: { id: "s2", score, grade }, previous: prev && { id: "s1", ...prev }, diff: diffFindings(before, now), observations: o });

  it("raises nothing when nothing got worse", () => {
    expect(run({ score: 90, grade: "A" }, [f("headers.permissions.missing", "LOW")], [f("headers.permissions.missing", "LOW")])).toEqual([]);
  });

  it("names removed headers in a HEADER_REMOVED alert", () => {
    const a = run({ score: 100, grade: "A" }, [], [f("headers.hsts.missing", "HIGH"), f("headers.csp.missing")], observations(), 79, "C");
    const removed = a.find((x) => x.kind === "HEADER_REMOVED")!;
    expect(removed.severity).toBe("HIGH");
    expect(removed.body).toContain("Title headers.hsts.missing");
    expect(removed.dedupKey).toBe("header-removed:s2");
    expect(a.some((x) => x.kind === "SCORE_DROP")).toBe(true);
  });

  it("alerts on new medium+ issues but not on new low ones", () => {
    expect(run({ score: 90, grade: "A" }, [], [f("dns.caa.missing", "LOW")], observations(), 98, "A")).toEqual([]);
    const a = run({ score: 90, grade: "A" }, [], [f("dns.spf.pass-all", "HIGH")], observations(), 85, "B");
    expect(a.map((x) => x.kind)).toEqual(["NEW_ISSUE", "SCORE_DROP"]);
  });

  it("alerts once per certificate per expiry threshold", () => {
    const a = run(null, null, [], leafDays(6));
    expect(a[0]).toMatchObject({ kind: "CERT_EXPIRING", severity: "HIGH", dedupKey: "cert:d1:FP1:7" });
    expect(run(null, null, [], leafDays(5)).find((x) => x.kind === "CERT_EXPIRING")!.dedupKey).toBe("cert:d1:FP1:7");
    expect(run(null, null, [], leafDays(12)).find((x) => x.kind === "CERT_EXPIRING")!.dedupKey).toBe("cert:d1:FP1:14");
    expect(run(null, null, [], leafDays(-1)).find((x) => x.kind === "CERT_EXPIRING")).toMatchObject({ severity: "CRITICAL", dedupKey: "cert:d1:FP1:expired" });
    // A renewed certificate (new fingerprint) can alert again.
    expect(run(null, null, [], leafDays(6, "FP2")).find((x) => x.kind === "CERT_EXPIRING")!.dedupKey).toBe("cert:d1:FP2:7");
    expect(run(null, null, [], leafDays(45))).toEqual([]);
  });

  it("summarises serious issues on the first scan", () => {
    const a = run(null, null, [f("transport.http.no-upgrade", "HIGH"), f("dns.caa.missing", "LOW")]);
    expect(a).toHaveLength(1);
    expect(a[0]).toMatchObject({ kind: "NEW_ISSUE", title: "First scan of shop.example.com found 1 serious issue" });
  });

  it("doesn't repeat an expiring certificate as a separate issue", () => {
    const first = run(null, null, [f("tls.cert.expires-7d", "HIGH")], leafDays(6));
    expect(first.map((x) => x.kind)).toEqual(["CERT_EXPIRING"]);
    const later = run({ score: 100, grade: "A" }, [], [f("tls.cert.expires-7d", "HIGH")], leafDays(6), 85, "B");
    expect(later.map((x) => x.kind)).toEqual(["CERT_EXPIRING", "SCORE_DROP"]);
  });

  it("reports a grade drop even when the score fell by less than 10", () => {
    const a = run({ score: 91, grade: "A" }, [], [], observations(), 85, "B");
    expect(a.map((x) => x.kind)).toEqual(["SCORE_DROP"]);
  });
});
