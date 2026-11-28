import dgram from "node:dgram";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { dnssecStatus, inspectDns, parseServer, type DnsLookups } from "@/lib/checks/dns";
import { encodeName, encodeQuery, parseResponse, TYPE, udpQuery, type DnsResponse } from "@/lib/checks/dnswire";

/** Builds a DNS response to `query` with the given flags and DS answers (using a compression pointer to the question name). */
function buildResponse(query: Buffer, opts: { rcode?: number; ad?: boolean; tc?: boolean; dsCount?: number; idOverride?: number }): Buffer {
  const id = opts.idOverride ?? query.readUInt16BE(0);
  // Question section ends before the OPT record (11 bytes) at the end of our query.
  const question = query.subarray(12, query.length - 11);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  let flags = 0x8000 | 0x0100 | 0x0080 | (opts.rcode ?? 0);
  if (opts.ad) flags |= 0x0020;
  if (opts.tc) flags |= 0x0200;
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(opts.dsCount ?? 0, 6);
  const answers: Buffer[] = [];
  for (let i = 0; i < (opts.dsCount ?? 0); i++) {
    const rr = Buffer.alloc(12 + 8);
    rr.writeUInt16BE(0xc00c, 0); // pointer to the question name at offset 12
    rr.writeUInt16BE(TYPE.DS, 2);
    rr.writeUInt16BE(1, 4);
    rr.writeUInt32BE(3600, 6);
    rr.writeUInt16BE(8, 10);
    Buffer.from([0x30, 0x39, 13, 2, 1, 2, 3, 4]).copy(rr, 12);
    answers.push(rr);
  }
  return Buffer.concat([header, question, ...answers]);
}

describe("DNS wire format", () => {
  it("encodes a DS query with RD, AD and the EDNS0 DO bit", () => {
    const q = encodeQuery(0x1234, "example.com", TYPE.DS, { dnssecOk: true });
    expect(q.readUInt16BE(0)).toBe(0x1234);
    expect(q.readUInt16BE(2) & 0x0100).toBe(0x0100);
    expect(q.readUInt16BE(2) & 0x0020).toBe(0x0020);
    expect(q.readUInt16BE(10)).toBe(1);
    expect(q.subarray(12, 25)).toEqual(Buffer.from("\x07example\x03com\x00", "latin1"));
    expect(q.readUInt16BE(25)).toBe(TYPE.DS);
    expect(q.readUInt32BE(q.length - 6) & 0x8000).toBe(0x8000);
  });

  it("parses answers through compression pointers", () => {
    const q = encodeQuery(7, "signed.example", TYPE.DS);
    const r = parseResponse(buildResponse(q, { ad: true, dsCount: 2 }));
    expect(r).toMatchObject({ id: 7, rcode: 0, authenticated: true, truncated: false });
    expect(r.answers.map((a) => [a.name, a.type])).toEqual([
      ["signed.example", TYPE.DS],
      ["signed.example", TYPE.DS],
    ]);
  });

  it("rejects malformed packets instead of reading out of bounds", () => {
    const q = encodeQuery(7, "a.example", TYPE.DS);
    const good = buildResponse(q, { dsCount: 1 });
    expect(() => parseResponse(good.subarray(0, good.length - 3))).toThrow();
    expect(() => parseResponse(Buffer.alloc(5))).toThrow();
    expect(() => parseResponse(q)).toThrow(/Not a DNS response/);
    // A pointer that points at itself must not loop forever.
    const loop = Buffer.from(good);
    loop.writeUInt16BE(0xc000 | (good.length - 20), good.length - 20);
    expect(() => parseResponse(loop)).toThrow();
    expect(() => encodeName(`${"a".repeat(64)}.com`)).toThrow();
  });
});

describe("udpQuery against a local resolver", () => {
  let server: dgram.Socket;
  let port: number;
  const behaviour: Record<string, { rcode?: number; ad?: boolean; dsCount?: number; wrongIdFirst?: boolean; silent?: boolean }> = {
    "signed.example": { ad: true, dsCount: 1, wrongIdFirst: true },
    "nosig.example": {},
    "slow.example": { silent: true },
  };
  beforeAll(async () => {
    server = dgram.createSocket("udp4");
    server.on("message", (msg, rinfo) => {
      const name = msg.subarray(12, msg.length - 15);
      const labels: string[] = [];
      for (let i = 0; i < name.length && name[i] !== 0; ) {
        labels.push(name.subarray(i + 1, i + 1 + name[i]).toString());
        i += name[i] + 1;
      }
      const b = behaviour[labels.join(".")] ?? { rcode: 3 };
      if (b.silent) return;
      // A spoofed reply with the wrong ID must be ignored by the client.
      if (b.wrongIdFirst) server.send(buildResponse(msg, { ...b, idOverride: (msg.readUInt16BE(0) + 1) & 0xffff, ad: false, dsCount: 0 }), rinfo.port, rinfo.address);
      server.send(buildResponse(msg, b), rinfo.port, rinfo.address);
    });
    await new Promise<void>((r) => server.bind(0, "127.0.0.1", () => r()));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => server.close());

  it("matches replies by ID and reads the AD flag", async () => {
    const q = udpQuery("127.0.0.1", port, 2000);
    const r = await q("signed.example", TYPE.DS);
    expect(r.authenticated).toBe(true);
    expect(r.answers).toHaveLength(1);
    expect(await dnssecStatus("signed.example", q)).toMatchObject({ status: "validated", zone: "signed.example" });
  });

  it("reports unsigned zones and times out silent resolvers", async () => {
    const q = udpQuery("127.0.0.1", port, 300);
    expect((await dnssecStatus("nosig.example", q)).status).toBe("unsigned");
    expect((await dnssecStatus("slow.example", q)).status).toBe("unknown");
  });
});

describe("dnssecStatus", () => {
  const fake =
    (table: Record<string, Partial<DnsResponse> | Error>) =>
    async (name: string): Promise<DnsResponse> => {
      const v = table[name] ?? { rcode: 0, answers: [] };
      if (v instanceof Error) throw v;
      return { id: 1, rcode: 0, authenticated: false, truncated: false, answers: [], ...v };
    };
  const ds = [{ name: "example.com", type: TYPE.DS, ttl: 1, data: Buffer.alloc(4) }];

  it("finds the DS record at the zone apex for a subdomain", async () => {
    expect(await dnssecStatus("www.shop.example.com", fake({ "example.com": { answers: ds, authenticated: true } }))).toMatchObject({
      status: "validated",
      zone: "example.com",
    });
    expect((await dnssecStatus("shop.example.com", fake({ "example.com": { answers: ds } }))).status).toBe("signed");
  });

  it("says unknown, not unsigned, when any answer is inconclusive", async () => {
    expect((await dnssecStatus("a.example.com", fake({ "example.com": { rcode: 2 } }))).status).toBe("unknown");
    expect((await dnssecStatus("a.example.com", fake({ "example.com": { truncated: true } }))).status).toBe("unknown");
    expect((await dnssecStatus("a.example.com", fake({ "a.example.com": new Error("boom") }))).status).toBe("unknown");
    expect((await dnssecStatus("a.example.com", null)).status).toBe("unknown");
    expect((await dnssecStatus("a.example.com", fake({ "a.example.com": { rcode: 3 } }))).status).toBe("unsigned");
  });
});

describe("inspectDns", () => {
  const codeErr = (code: string) => Object.assign(new Error(code), { code });
  const lookups = (over: Partial<DnsLookups> = {}): DnsLookups => ({
    resolveTxt: async (n) => {
      if (n === "shop.example.com") return [["v=spf1 include:_spf.example.net", " -all"], ["google-site-verification=abc"]];
      if (n === "_dmarc.example.com") return [["v=DMARC1; p=quarantine"]];
      throw codeErr("ENODATA");
    },
    resolveCaa: async (n) => (n === "example.com" ? [{ critical: 0, issue: "letsencrypt.org" }, { critical: 0, iodef: "mailto:sec@example.com" }] : Promise.reject(codeErr("ENODATA"))),
    resolveMx: async () => [
      { exchange: "mx2.example.net", priority: 20 },
      { exchange: "mx1.example.net", priority: 10 },
    ],
    query: async () => ({ id: 1, rcode: 0, authenticated: false, truncated: false, answers: [] }),
    ...over,
  });

  it("climbs to the parent for CAA and DMARC, joins TXT chunks and sorts MX", async () => {
    const d = await inspectDns("shop.example.com", lookups());
    expect(d.caa).toEqual({
      ok: true,
      foundAt: "example.com",
      records: [
        { critical: 0, tag: "issue", value: "letsencrypt.org" },
        { critical: 0, tag: "iodef", value: "mailto:sec@example.com" },
      ],
    });
    expect(d.spf).toEqual({ ok: true, records: ["v=spf1 include:_spf.example.net -all"] });
    expect(d.dmarc).toEqual({ ok: true, foundAt: "example.com", records: ["v=DMARC1; p=quarantine"] });
    expect(d.mx.ok && d.mx.records.map((r) => r.exchange)).toEqual(["mx1.example.net", "mx2.example.net"]);
    expect(d.dnssec.status).toBe("unsigned");
  });

  it("records resolver failures as failed lookups rather than as missing records", async () => {
    const d = await inspectDns("shop.example.com", lookups({ resolveMx: () => Promise.reject(codeErr("ETIMEOUT")), resolveTxt: () => Promise.reject(codeErr("ESERVFAIL")) }));
    expect(d.mx).toEqual({ ok: false, error: "DNS lookup failed (ETIMEOUT)" });
    expect(d.spf.ok).toBe(false);
    expect(d.dmarc.ok).toBe(false);
  });

  it("parses resolver addresses with and without ports", () => {
    expect(parseServer("1.1.1.1")).toEqual({ host: "1.1.1.1", port: 53 });
    expect(parseServer("1.1.1.1:5353")).toEqual({ host: "1.1.1.1", port: 5353 });
    expect(parseServer("2606:4700::1111")).toEqual({ host: "2606:4700::1111", port: 53 });
    expect(parseServer("[2606:4700::1111]:5353")).toEqual({ host: "2606:4700::1111", port: 5353 });
    expect(parseServer("")).toBeNull();
  });
});
