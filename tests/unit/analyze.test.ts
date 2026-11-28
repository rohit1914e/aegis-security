import { describe, expect, it } from "vitest";
import { analyze, parseCsp, parseSetCookie } from "@/lib/scan/analyze";
import { COOKIE_CAP, scoreFindings } from "@/lib/scan/score";
import { GOOD_HEADERS, goodDns, goodTls, observations, page } from "../helpers/observations";

const keys = (o = observations()) => analyze(o).map((f) => f.key);
const withHeaders = (patch: Record<string, string | undefined>) => {
  const h: Record<string, string> = { ...GOOD_HEADERS };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) delete h[k];
    else h[k] = v;
  }
  return observations({ https: page(h) });
};
const leafWith = (patch: object) => {
  const t = goodTls() as Extract<ReturnType<typeof goodTls>, { ok: true }>;
  return goodTls({ leaf: { ...t.leaf, ...patch } });
};

describe("a well-configured site", () => {
  it("has no findings and scores 100 / A", () => {
    expect(analyze(observations())).toEqual([]);
    expect(scoreFindings([])).toMatchObject({ score: 100, grade: "A" });
  });
});

describe("transport rules", () => {
  it("flags missing HTTPS as critical, which forces an F", () => {
    const o = observations({ https: { ok: false, error: "connect ECONNREFUSED" }, tls: { ok: false, error: "refused" } });
    const f = analyze(o);
    expect(f.map((x) => x.key)).toContain("transport.https.unavailable");
    // TLS failure isn't double-counted when HTTPS itself is down.
    expect(f.map((x) => x.key)).not.toContain("tls.handshake.failed");
    expect(scoreFindings(f).grade).toBe("F");
  });

  it("flags HTTP that doesn't redirect to HTTPS", () => {
    const o = observations({ http: page(GOOD_HEADERS, [], "http://shop.example.com/") });
    expect(keys(o)).toContain("transport.http.no-upgrade");
  });

  it("flags HTTPS that redirects to HTTP", () => {
    expect(keys(observations({ https: page(GOOD_HEADERS, [], "http://shop.example.com/") }))).toContain("transport.https.downgrade");
  });
});

describe("header rules", () => {
  it.each([
    ["strict-transport-security", "headers.hsts.missing"],
    ["content-security-policy", "headers.framing.missing"],
    ["x-content-type-options", "headers.nosniff.missing"],
    ["referrer-policy", "headers.referrer.missing"],
    ["permissions-policy", "headers.permissions.missing"],
  ])("removing %s produces %s", (header, key) => {
    const o = header === "content-security-policy" ? withHeaders({ [header]: undefined, "x-frame-options": undefined }) : withHeaders({ [header]: undefined });
    expect(keys(o)).toContain(key);
  });

  it("treats CSP frame-ancestors as framing protection without X-Frame-Options", () => {
    expect(keys(withHeaders({ "x-frame-options": undefined }))).not.toContain("headers.framing.missing");
  });

  it("distinguishes a missing CSP from a report-only CSP", () => {
    expect(keys(withHeaders({ "content-security-policy": undefined }))).toContain("headers.csp.missing");
    expect(keys(withHeaders({ "content-security-policy": undefined, "content-security-policy-report-only": "default-src 'self'" }))).toContain(
      "headers.csp.report-only",
    );
  });

  it("grades HSTS max-age and directives", () => {
    expect(keys(withHeaders({ "strict-transport-security": "max-age=0" }))).toContain("headers.hsts.disabled");
    expect(keys(withHeaders({ "strict-transport-security": "includeSubDomains" }))).toContain("headers.hsts.invalid");
    expect(keys(withHeaders({ "strict-transport-security": "max-age=86400; includeSubDomains" }))).toContain("headers.hsts.short");
    expect(keys(withHeaders({ "strict-transport-security": "max-age=31536000" }))).toContain("headers.hsts.no-subdomains");
    expect(keys(withHeaders({ "strict-transport-security": 'max-age="31536000"; includeSubDomains' }))).not.toContain("headers.hsts.invalid");
  });

  it("only checks HSTS over HTTPS", () => {
    const o = observations({ https: { ok: false, error: "x" }, http: page({ ...GOOD_HEADERS, "strict-transport-security": "" }, [], "http://shop.example.com/") });
    expect(keys(o).filter((k) => k.startsWith("headers.hsts"))).toEqual([]);
  });

  it("judges CSP script sources", () => {
    expect(keys(withHeaders({ "content-security-policy": "default-src 'self' 'unsafe-inline'" }))).toContain("headers.csp.unsafe-inline");
    expect(keys(withHeaders({ "content-security-policy": "script-src 'self' 'unsafe-inline' 'nonce-abc'" }))).not.toContain("headers.csp.unsafe-inline");
    expect(keys(withHeaders({ "content-security-policy": "script-src 'unsafe-inline' 'strict-dynamic'" }))).not.toContain("headers.csp.unsafe-inline");
    expect(keys(withHeaders({ "content-security-policy": "script-src 'self' 'unsafe-eval'" }))).toContain("headers.csp.unsafe-eval");
    expect(keys(withHeaders({ "content-security-policy": "default-src *" }))).toContain("headers.csp.permissive-scripts");
    expect(keys(withHeaders({ "content-security-policy": "script-src https:" }))).toContain("headers.csp.permissive-scripts");
    expect(keys(withHeaders({ "content-security-policy": "img-src 'self'" }))).toContain("headers.csp.no-script-policy");
    // script-src takes precedence over default-src.
    expect(keys(withHeaders({ "content-security-policy": "default-src *; script-src 'self'" }))).not.toContain("headers.csp.permissive-scripts");
  });

  it("uses the last valid Referrer-Policy value, like browsers", () => {
    expect(keys(withHeaders({ "referrer-policy": "unsafe-url" }))).toContain("headers.referrer.unsafe");
    expect(keys(withHeaders({ "referrer-policy": "unsafe-url, strict-origin" }))).not.toContain("headers.referrer.unsafe");
    expect(keys(withHeaders({ "referrer-policy": "no-referrer-when-downgrade" }))).toContain("headers.referrer.weak");
  });

  it("flags stack disclosure", () => {
    expect(keys(withHeaders({ "x-powered-by": "Express" }))).toContain("headers.disclosure.powered-by");
    expect(keys(withHeaders({ server: "Apache/2.4.41 (Ubuntu)" }))).toContain("headers.disclosure.server-version");
    expect(keys(withHeaders({ server: "cloudflare" }))).not.toContain("headers.disclosure.server-version");
  });

  it("parses CSP directives case-insensitively and keeps the first duplicate", () => {
    const m = parseCsp("Default-Src 'SELF'; script-src a.com; script-src b.com");
    expect(m.get("default-src")).toEqual(["'self'"]);
    expect(m.get("script-src")).toEqual(["a.com"]);
  });
});

describe("cookie rules", () => {
  const withCookies = (c: string[]) => observations({ https: page(GOOD_HEADERS, c) });

  it("flags missing Secure, HttpOnly and SameSite", () => {
    const k = keys(withCookies(["session=abc123; Path=/"]));
    expect(k).toEqual(expect.arrayContaining(["cookies.session.no-secure", "cookies.session.no-httponly", "cookies.session.no-samesite"]));
  });

  it("accepts a hardened cookie and flags SameSite=None without Secure", () => {
    expect(keys(withCookies(["sid=x; Secure; HttpOnly; SameSite=Lax; Path=/"]))).toEqual([]);
    const k = keys(withCookies(["track=1; SameSite=None; HttpOnly"]));
    expect(k).toContain("cookies.track.samesite-none-insecure");
    expect(k).not.toContain("cookies.track.no-secure");
  });

  it("never stores cookie values in evidence", () => {
    const f = analyze(withCookies(["session=SUPERSECRETVALUE; Path=/"]));
    expect(f.every((x) => !(x.evidence ?? "").includes("SUPERSECRETVALUE"))).toBe(true);
    expect(parseSetCookie("a=b=c; Secure")).toMatchObject({ name: "a", secure: true, httpOnly: false, sameSite: null });
  });

  it("caps the total cookie deduction", () => {
    const many = Array.from({ length: 10 }, (_, i) => `c${i}=v; Path=/`);
    const scored = scoreFindings(analyze(withCookies(many)));
    const cookieTotal = scored.findings.filter((f) => f.category === "COOKIES").reduce((s, f) => s + f.deduction, 0);
    expect(cookieTotal).toBe(COOKIE_CAP);
    expect(scored.score).toBe(100 - COOKIE_CAP);
  });
});

describe("TLS rules", () => {
  it.each([
    [-1, "tls.cert.expired", "CRITICAL"],
    [0, "tls.cert.expires-7d", "HIGH"],
    [7, "tls.cert.expires-7d", "HIGH"],
    [8, "tls.cert.expires-14d", "MEDIUM"],
    [30, "tls.cert.expires-30d", "LOW"],
  ])("a certificate with %i days left gives %s (%s)", (daysLeft, key, severity) => {
    const f = analyze(observations({ tls: leafWith({ daysLeft }) })).find((x) => x.key === key);
    expect(f?.severity).toBe(severity);
  });

  it("is quiet about a certificate with 31+ days left", () => {
    expect(keys(observations({ tls: leafWith({ daysLeft: 31 }) })).filter((k) => k.startsWith("tls.cert"))).toEqual([]);
  });

  it("classifies trust failures", () => {
    const t = (authorizationError: string) => observations({ tls: goodTls({ authorized: false, authorizationError }) });
    expect(keys(t("DEPTH_ZERO_SELF_SIGNED_CERT"))).toContain("tls.cert.self-signed");
    expect(keys(t("UNABLE_TO_VERIFY_LEAF_SIGNATURE"))).toContain("tls.cert.incomplete-chain");
    expect(keys(t("CERT_REVOKED"))).toContain("tls.cert.untrusted");
    // Expiry and name mismatch have their own findings and aren't double-counted.
    expect(keys(t("CERT_HAS_EXPIRED"))).not.toContain("tls.cert.untrusted");
  });

  it("flags hostname mismatch, small keys, legacy protocols and weak suites", () => {
    expect(keys(observations({ tls: goodTls({ hostnameMatch: false, hostnameError: "Host: x. is not in the cert's altnames" }) }))).toContain(
      "tls.cert.hostname-mismatch",
    );
    expect(keys(observations({ tls: leafWith({ keyType: "rsa", keyBits: 1024 }) }))).toContain("tls.cert.weak-key");
    expect(keys(observations({ tls: leafWith({ keyType: "rsa", keyBits: 2048 }) }))).not.toContain("tls.cert.weak-key");
    expect(keys(observations({ tls: goodTls({ legacy: "accepted", legacyDetail: "TLSv1" }) }))).toContain("tls.protocol.legacy");
    expect(keys(observations({ tls: goodTls({ legacy: "unknown" }) }))).toContain("tls.protocol.legacy-untested");

    const rsaKx = keys(observations({ tls: goodTls({ protocol: "TLSv1.2", cipher: { name: "AES128-SHA", standardName: "TLS_RSA_WITH_AES_128_CBC_SHA" } }) }));
    expect(rsaKx).toEqual(expect.arrayContaining(["tls.protocol.no-tls13", "tls.cipher.no-forward-secrecy", "tls.cipher.cbc"]));
    const modern12 = keys(
      observations({ tls: goodTls({ protocol: "TLSv1.2", cipher: { name: "ECDHE-RSA-AES128-GCM-SHA256", standardName: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" } }) }),
    );
    expect(modern12.filter((k) => k.startsWith("tls.cipher"))).toEqual([]);
    expect(keys(observations({ tls: goodTls({ cipher: { name: "RC4-MD5", standardName: "TLS_RSA_WITH_RC4_128_MD5" } }) }))).toContain("tls.cipher.weak");
  });
});

describe("DNS rules", () => {
  const dns = (patch: Parameters<typeof goodDns>[0]) => keys(observations({ dns: goodDns(patch) }));
  const sev = (patch: Parameters<typeof goodDns>[0], key: string) => analyze(observations({ dns: goodDns(patch) })).find((f) => f.key === key)?.severity;

  it("flags a missing CAA record", () => {
    expect(dns({ caa: { ok: true, foundAt: null, records: [] } })).toContain("dns.caa.missing");
  });

  it("weighs SPF and DMARC by whether the domain receives mail", () => {
    expect(sev({ spf: { ok: true, records: [] } }, "dns.spf.missing")).toBe("MEDIUM");
    expect(sev({ spf: { ok: true, records: [] }, mx: { ok: true, records: [] } }, "dns.spf.missing")).toBe("LOW");
    expect(sev({ dmarc: { ok: true, foundAt: null, records: [] } }, "dns.dmarc.missing")).toBe("MEDIUM");
  });

  it("judges the SPF all mechanism", () => {
    expect(dns({ spf: { ok: true, records: ["v=spf1 +all"] } })).toContain("dns.spf.pass-all");
    expect(dns({ spf: { ok: true, records: ["v=spf1 a mx ?all"] } })).toContain("dns.spf.neutral-all");
    expect(dns({ spf: { ok: true, records: ["v=spf1 a mx"] } })).toContain("dns.spf.no-all");
    expect(dns({ spf: { ok: true, records: ["v=spf1 redirect=_spf.example.com"] } })).not.toContain("dns.spf.no-all");
    expect(dns({ spf: { ok: true, records: ["v=spf1 a ~all", "v=spf1 mx -all"] } })).toContain("dns.spf.multiple");
  });

  it("judges DMARC policies, including inherited subdomain policies", () => {
    expect(dns({ dmarc: { ok: true, foundAt: "shop.example.com", records: ["v=DMARC1; p=none"] } })).toContain("dns.dmarc.monitor-only");
    expect(dns({ dmarc: { ok: true, foundAt: "shop.example.com", records: ["v=DMARC1; rua=mailto:x@y"] } })).toContain("dns.dmarc.invalid");
    expect(dns({ dmarc: { ok: true, foundAt: "example.com", records: ["v=DMARC1; p=reject; sp=none"] } })).toContain("dns.dmarc.monitor-only");
    expect(dns({ dmarc: { ok: true, foundAt: "example.com", records: ["v=DMARC1; p=reject"] } })).not.toContain("dns.dmarc.monitor-only");
  });

  it("reports DNSSEC state and failed lookups without guessing", () => {
    expect(dns({ dnssec: { status: "unsigned", zone: null, detail: "" } })).toContain("dns.dnssec.unsigned");
    expect(sev({ dnssec: { status: "unknown", zone: null, detail: "timeout" } }, "dns.dnssec.unknown")).toBe("INFO");
    expect(dns({ dnssec: { status: "signed", zone: "example.com", detail: "" } }).filter((k) => k.includes("dnssec"))).toEqual([]);
    expect(sev({ spf: { ok: false, error: "ETIMEOUT" } }, "dns.spf.lookup-failed")).toBe("INFO");
  });

  it("recognises a null MX", () => {
    expect(dns({ mx: { ok: true, records: [{ exchange: "", priority: 0 }] } })).toContain("dns.mx.none");
  });
});

describe("scoring rubric", () => {
  it("subtracts by severity and grades by band", () => {
    const f = (severity: "HIGH" | "MEDIUM" | "LOW" | "INFO" | "CRITICAL", n = 1) =>
      Array.from({ length: n }, (_, i) => ({ key: `k.${severity}.${i}`, category: "HEADERS" as const, severity, title: "", detail: "", recommendation: "" }));
    expect(scoreFindings(f("HIGH"))).toMatchObject({ score: 85, grade: "B" });
    expect(scoreFindings([...f("MEDIUM", 2), ...f("LOW", 2)])).toMatchObject({ score: 84, grade: "B" });
    expect(scoreFindings(f("INFO", 5))).toMatchObject({ score: 100, grade: "A" });
    expect(scoreFindings(f("MEDIUM", 5))).toMatchObject({ score: 70, grade: "C" });
    expect(scoreFindings(f("HIGH", 3))).toMatchObject({ score: 55, grade: "D" });
    expect(scoreFindings(f("HIGH", 10))).toMatchObject({ score: 0, grade: "F" });
    // A critical finding is an F even when the points alone would say D.
    expect(scoreFindings(f("CRITICAL"))).toMatchObject({ score: 60, grade: "F" });
  });
});
