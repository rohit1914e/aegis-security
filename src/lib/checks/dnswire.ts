import dgram from "node:dgram";
import { randomInt } from "node:crypto";
import { isIP } from "node:net";

/**
 * Just enough of the DNS wire format (RFC 1035, EDNS0 RFC 6891) to ask a
 * resolver for DS records with the DNSSEC OK bit set and read back the
 * Authenticated Data flag. node:dns exposes neither DS records nor the AD flag.
 */

export const TYPE = { A: 1, NS: 2, SOA: 6, TXT: 16, AAAA: 28, OPT: 41, DS: 43, RRSIG: 46, DNSKEY: 48 } as const;

const FLAG_QR = 0x8000;
const FLAG_TC = 0x0200;
const FLAG_RD = 0x0100;
const FLAG_AD = 0x0020;

export function encodeName(name: string): Buffer {
  const parts: Buffer[] = [];
  for (const label of name.replace(/\.$/, "").split(".")) {
    if (!label) continue;
    const bytes = Buffer.from(label, "ascii");
    if (bytes.length > 63) throw new Error(`DNS label too long: ${label}`);
    parts.push(Buffer.from([bytes.length]), bytes);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

export function encodeQuery(id: number, name: string, type: number, opts: { dnssecOk?: boolean } = {}): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  // Recursion desired, and AD=1 asks the resolver to report validation (RFC 6840 5.7).
  header.writeUInt16BE(FLAG_RD | FLAG_AD, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(0, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(1, 10); // ARCOUNT: the OPT record
  const question = Buffer.concat([encodeName(name), Buffer.from([type >> 8, type & 0xff, 0, 1])]);
  const opt = Buffer.alloc(11);
  opt.writeUInt8(0, 0); // root name
  opt.writeUInt16BE(TYPE.OPT, 1);
  opt.writeUInt16BE(1232, 3); // UDP payload size
  opt.writeUInt32BE(opts.dnssecOk ? 0x00008000 : 0, 5); // ext-rcode, version, DO bit
  opt.writeUInt16BE(0, 9);
  return Buffer.concat([header, question, opt]);
}

export type DnsAnswer = { name: string; type: number; ttl: number; data: Buffer };
export type DnsResponse = {
  id: number;
  rcode: number;
  authenticated: boolean;
  truncated: boolean;
  answers: DnsAnswer[];
};

function readName(buf: Buffer, offset: number, depth = 0): { name: string; next: number } {
  if (depth > 20) throw new Error("DNS name compression loop");
  const labels: string[] = [];
  let pos = offset;
  for (;;) {
    if (pos >= buf.length) throw new Error("DNS name runs past the packet");
    const len = buf[pos];
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) throw new Error("Truncated compression pointer");
      const pointer = ((len & 0x3f) << 8) | buf[pos + 1];
      // Pointers must point backwards; together with the depth cap this rules out loops.
      if (pointer >= pos) throw new Error("Forward compression pointer");
      const rest = readName(buf, pointer, depth + 1);
      if (rest.name) labels.push(rest.name);
      return { name: labels.join("."), next: pos + 2 };
    }
    if (len & 0xc0) throw new Error("Unsupported DNS label type");
    pos++;
    if (len === 0) break;
    if (pos + len > buf.length) throw new Error("DNS label runs past the packet");
    labels.push(buf.toString("ascii", pos, pos + len));
    pos += len;
  }
  return { name: labels.join("."), next: pos };
}

export function parseResponse(buf: Buffer): DnsResponse {
  if (buf.length < 12) throw new Error("DNS response shorter than a header");
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  if (!(flags & FLAG_QR)) throw new Error("Not a DNS response");
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let pos = 12;
  for (let i = 0; i < qd; i++) {
    pos = readName(buf, pos).next + 4;
  }
  const answers: DnsAnswer[] = [];
  for (let i = 0; i < an; i++) {
    const { name, next } = readName(buf, pos);
    if (next + 10 > buf.length) throw new Error("Truncated resource record");
    const type = buf.readUInt16BE(next);
    const ttl = buf.readUInt32BE(next + 4);
    const rdlen = buf.readUInt16BE(next + 8);
    const start = next + 10;
    if (start + rdlen > buf.length) throw new Error("Resource record data runs past the packet");
    answers.push({ name, type, ttl, data: buf.subarray(start, start + rdlen) });
    pos = start + rdlen;
  }
  return { id, rcode: flags & 0x000f, authenticated: Boolean(flags & FLAG_AD), truncated: Boolean(flags & FLAG_TC), answers };
}

export type DnsQuery = (name: string, type: number) => Promise<DnsResponse>;

/** One UDP query with a random ID; replies from any other address or with another ID are ignored. */
export function udpQuery(server: string, port = 53, timeoutMs = 3000): DnsQuery {
  return (name, type) =>
    new Promise((resolve, reject) => {
      const host = server.replace(/%.*$/, "");
      const socket = dgram.createSocket(isIP(host) === 6 ? "udp6" : "udp4");
      const id = randomInt(0, 0x10000);
      const timer = setTimeout(() => {
        socket.close();
        reject(new Error(`No answer from DNS resolver ${server} within ${timeoutMs} ms`));
      }, timeoutMs);
      socket.on("message", (msg, rinfo) => {
        if (rinfo.port !== port) return;
        let parsed: DnsResponse;
        try {
          parsed = parseResponse(msg);
        } catch {
          return;
        }
        if (parsed.id !== id) return;
        clearTimeout(timer);
        socket.close();
        resolve(parsed);
      });
      socket.on("error", (e) => {
        clearTimeout(timer);
        socket.close();
        reject(e);
      });
      socket.send(encodeQuery(id, name, type, { dnssecOk: true }), port, host);
    });
}
