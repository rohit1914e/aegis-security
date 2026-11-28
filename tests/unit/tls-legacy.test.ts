import { afterAll, describe, expect, it } from "vitest";
import { inspectTls } from "@/lib/checks/tls";
import { analyze } from "@/lib/scan/analyze";
import { makeCa, makeLeaf } from "../helpers/certs";
import { startHttps, testContext, type TestServer } from "../helpers/servers";
import { observations } from "../helpers/observations";

const HOST = "legacy.example.com";
const ca = makeCa();
const servers: TestServer[] = [];
afterAll(() => Promise.all(servers.map((s) => s.close())));

async function probe(extra: object) {
  const s = await startHttps(makeLeaf({ names: [HOST], ca }), (_q, r) => r.end("ok"), "127.0.0.1", extra);
  servers.push(s);
  return inspectTls(HOST, testContext({ hosts: { [HOST]: ["127.0.0.1"] }, allow: ["127.0.0.1"], ports: { 443: s.port }, ca: [ca.cert] }));
}

describe("legacy TLS probe", () => {
  it("detects a server that still completes a TLS 1.0/1.1 handshake", async () => {
    const t = await probe({ minVersion: "TLSv1", ciphers: "DEFAULT:@SECLEVEL=0" });
    expect(t.ok).toBe(true);
    if (!t.ok) return;
    expect(t.legacy).toBe("accepted");
    expect(t.legacyDetail).toMatch(/TLSv1(\.1)?/);
    // The normal handshake still negotiates the best version.
    expect(t.protocol).toBe("TLSv1.3");
    expect(analyze(observations({ tls: t })).map((f) => f.key)).toContain("tls.protocol.legacy");
  });

  it("reports a modern-only server as refusing legacy versions", async () => {
    const t = await probe({ minVersion: "TLSv1.2" });
    expect(t.ok && t.legacy).toBe("refused");
    if (t.ok) expect(analyze(observations({ tls: t })).map((f) => f.key)).not.toContain("tls.protocol.legacy");
  });
});
