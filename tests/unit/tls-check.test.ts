import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { inspectTls } from "@/lib/checks/tls";
import { makeCa, makeLeaf } from "../helpers/certs";
import { startHttps, testContext, type TestServer } from "../helpers/servers";

const HOST = "site.example.com";
const ca = makeCa();
const servers: TestServer[] = [];

async function serve(pem: { key: string; cert: string }, extra = {}) {
  const s = await startHttps(pem, (_q, r) => r.end("ok"), "127.0.0.1", extra);
  servers.push(s);
  return s;
}
const ctxFor = (port: number, trustCa = true) =>
  testContext({ hosts: { [HOST]: ["127.0.0.1"] }, allow: ["127.0.0.1"], ports: { 443: port }, ca: trustCa ? [ca.cert] : undefined });

afterAll(async () => {
  await Promise.all(servers.map((s) => s.close()));
});

describe("inspectTls", () => {
  let good: TestServer;
  beforeAll(async () => {
    const leaf = makeLeaf({ names: [HOST, `www.${HOST}`], days: 80, ca });
    // Send the root along with the leaf, as servers send intermediates.
    good = await serve({ key: leaf.key, cert: leaf.cert + ca.cert });
  });

  it("reports a valid chain, the negotiated protocol and cipher, and the certificate details", async () => {
    const t = await inspectTls(HOST, ctxFor(good.port));
    expect(t.ok).toBe(true);
    if (!t.ok) return;
    expect(t.authorized).toBe(true);
    expect(t.authorizationError).toBeNull();
    expect(t.hostnameMatch).toBe(true);
    expect(t.protocol).toBe("TLSv1.3");
    expect(t.cipher.standardName).toMatch(/TLS_(AES|CHACHA20)/);
    expect(t.leaf.subject).toBe(HOST);
    expect(t.leaf.issuer).toBe("Aegis Test Root");
    expect(t.leaf.subjectAltNames).toEqual([HOST, `www.${HOST}`]);
    expect(t.leaf.daysLeft).toBeGreaterThanOrEqual(79);
    expect(t.leaf.daysLeft).toBeLessThanOrEqual(80);
    expect(t.leaf.keyType).toBe("rsa");
    expect(t.leaf.keyBits).toBe(2048);
    expect(t.chain.length).toBeGreaterThanOrEqual(1);
    // Node's default server refuses TLS 1.0/1.1; the probe must not call that "accepted".
    expect(["refused", "unknown"]).toContain(t.legacy);
  });

  it("flags a self-signed certificate as untrusted", async () => {
    const s = await serve(makeLeaf({ names: [HOST] }));
    const t = await inspectTls(HOST, ctxFor(s.port));
    expect(t.ok && t.authorized).toBe(false);
    if (t.ok) expect(t.authorizationError).toBe("DEPTH_ZERO_SELF_SIGNED_CERT");
  });

  it("flags a chain that doesn't lead to a trusted root", async () => {
    const t = await inspectTls(HOST, ctxFor(good.port, false));
    expect(t.ok && t.authorized).toBe(false);
    if (t.ok) expect(t.authorizationError).toMatch(/UNABLE_TO|SELF_SIGNED_CERT_IN_CHAIN/);
  });

  it("detects a hostname mismatch", async () => {
    const s = await serve(makeLeaf({ names: ["other.example.net"], ca }));
    const t = await inspectTls(HOST, ctxFor(s.port));
    expect(t.ok).toBe(true);
    if (!t.ok) return;
    expect(t.hostnameMatch).toBe(false);
    expect(t.hostnameError).toMatch(/other\.example\.net/);
  });

  it("measures days left on an expiring and an expired certificate", async () => {
    const soon = await serve(makeLeaf({ names: [HOST], days: 5, ca }));
    const t1 = await inspectTls(HOST, ctxFor(soon.port));
    expect(t1.ok && t1.leaf.daysLeft).toBeGreaterThanOrEqual(4);
    expect(t1.ok && t1.leaf.daysLeft).toBeLessThanOrEqual(5);

    const old = await serve(makeLeaf({ names: [HOST], days: -3, ca }));
    const t2 = await inspectTls(HOST, ctxFor(old.port));
    expect(t2.ok).toBe(true);
    if (!t2.ok) return;
    expect(t2.leaf.daysLeft).toBeLessThan(0);
    expect(t2.authorizationError).toBe("CERT_HAS_EXPIRED");
  });

  it("notices a server capped at TLS 1.2", async () => {
    const s = await serve(makeLeaf({ names: [HOST], ca }), { maxVersion: "TLSv1.2" });
    const t = await inspectTls(HOST, ctxFor(s.port));
    expect(t.ok && t.protocol).toBe("TLSv1.2");
    if (t.ok) expect(t.ephemeral?.type).toBe("ECDH");
  });

  it("refuses to connect when the name resolves to a private address", async () => {
    const before = good.requests.length;
    const ctx = testContext({ hosts: { [HOST]: ["10.20.30.40"] }, ports: { 443: good.port } });
    const t = await inspectTls(HOST, ctx);
    expect(t.ok).toBe(false);
    if (!t.ok) expect(t.error).toMatch(/private network/);
    expect(good.requests.length).toBe(before);
  });

  it("reports a closed port as a failed handshake", async () => {
    const t = await inspectTls(HOST, testContext({ hosts: { [HOST]: ["127.0.0.1"] }, allow: ["127.0.0.1"], ports: { 443: 1 } }), { timeoutMs: 2000 });
    expect(t.ok).toBe(false);
    if (!t.ok) expect(t.error).toMatch(/TLS handshake on port 443 failed/);
  });
});
