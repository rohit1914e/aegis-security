import dns, { Resolver } from "node:dns/promises";
import { ancestorNames } from "@/lib/net/hostname";
import { TYPE, udpQuery, type DnsQuery } from "@/lib/checks/dnswire";
import type { DnsList, DnsObservation, DnssecObservation } from "@/lib/scan/types";

/** The lookups the DNS check needs; production uses node:dns, tests pass fakes. */
export type DnsLookups = {
  resolveTxt(name: string): Promise<string[][]>;
  resolveCaa(name: string): Promise<{ critical: number; issue?: string; issuewild?: string; iodef?: string; contactemail?: string; contactphone?: string }[]>;
  resolveMx(name: string): Promise<{ exchange: string; priority: number }[]>;
  /** Raw DS query for DNSSEC; null when no resolver address is known. */
  query: DnsQuery | null;
};

const EMPTY = new Set(["ENODATA", "ENOTFOUND", "NXDOMAIN"]);

export function systemDnsLookups(): DnsLookups {
  const r = new Resolver({ timeout: 4000, tries: 2 });
  const custom = (process.env.DNS_RESOLVER ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (custom.length) r.setServers(custom);
  const server = parseServer(custom[0] ?? dns.getServers()[0] ?? "");
  return {
    resolveTxt: (n) => r.resolveTxt(n),
    resolveCaa: (n) => r.resolveCaa(n),
    resolveMx: (n) => r.resolveMx(n),
    query: server ? udpQuery(server.host, server.port) : null,
  };
}

/** "1.1.1.1", "1.1.1.1:5353", "2606:4700::1111" or "[2606:4700::1111]:5353" -> host and port. */
export function parseServer(s: string): { host: string; port: number } | null {
  const v = s.trim();
  if (!v) return null;
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(v);
  if (bracketed) return { host: bracketed[1], port: bracketed[2] ? Number(bracketed[2]) : 53 };
  const v4port = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/.exec(v);
  if (v4port) return { host: v4port[1], port: Number(v4port[2]) };
  return { host: v, port: 53 };
}

async function list<T>(fn: () => Promise<T[]>): Promise<DnsList<T>> {
  try {
    return { ok: true, records: await fn() };
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code ?? "";
    if (EMPTY.has(code)) return { ok: true, records: [] };
    return { ok: false, error: `DNS lookup failed (${code || (e instanceof Error ? e.message : "error")})` };
  }
}

const joinTxt = (records: string[][]) => records.map((chunks) => chunks.join(""));

/** CAA applies from the closest ancestor that has any CAA records (RFC 8659 tree climbing). */
async function caa(hostname: string, d: DnsLookups): Promise<DnsObservation["caa"]> {
  for (const name of ancestorNames(hostname)) {
    const res = await list(() => d.resolveCaa(name));
    if (!res.ok) return res;
    if (res.records.length) {
      return {
        ok: true,
        foundAt: name,
        records: res.records.map((r) => {
          const tag = (["issue", "issuewild", "iodef", "contactemail", "contactphone"] as const).find((t) => r[t] !== undefined) ?? "unknown";
          return { critical: r.critical, tag, value: tag === "unknown" ? "" : String(r[tag]) };
        }),
      };
    }
  }
  return { ok: true, foundAt: null, records: [] };
}

/** DMARC at _dmarc.<host>, falling back to the parent domains (their sp= policy covers subdomains). */
async function dmarc(hostname: string, d: DnsLookups): Promise<DnsObservation["dmarc"]> {
  for (const name of ancestorNames(hostname)) {
    const res = await list(() => d.resolveTxt(`_dmarc.${name}`));
    if (!res.ok) return res;
    const records = joinTxt(res.records).filter((t) => /^v=DMARC1\b/i.test(t.trim()));
    if (records.length) return { ok: true, foundAt: name, records };
  }
  return { ok: true, foundAt: null, records: [] };
}

/**
 * DNSSEC, where it can be determined. A DS record for the name (or a parent)
 * means the delegation is signed; the AD flag on that answer means the
 * resolver also validated it. Anything inconclusive (timeouts, SERVFAIL,
 * truncation) is reported as unknown rather than guessed.
 */
export async function dnssecStatus(hostname: string, query: DnsQuery | null): Promise<DnssecObservation> {
  if (!query) return { status: "unknown", zone: null, detail: "No DNS resolver address is configured, so DNSSEC couldn't be checked" };
  let inconclusive: string | null = null;
  for (const name of ancestorNames(hostname)) {
    try {
      const res = await query(name, TYPE.DS);
      if (res.truncated) {
        inconclusive = `The DS answer for ${name} was truncated`;
        continue;
      }
      if (res.rcode === 2) {
        inconclusive = `The resolver returned SERVFAIL for ${name} (DNSSEC validation failure or resolver error)`;
        continue;
      }
      if (res.rcode !== 0 && res.rcode !== 3) {
        inconclusive = `The resolver returned error code ${res.rcode} for ${name}`;
        continue;
      }
      const ds = res.answers.filter((a) => a.type === TYPE.DS);
      if (ds.length) {
        return res.authenticated
          ? { status: "validated", zone: name, detail: `${name} has ${ds.length} DS record(s) and the resolver validated the chain (AD flag set)` }
          : { status: "signed", zone: name, detail: `${name} has ${ds.length} DS record(s); the resolver did not report validation (no AD flag)` };
      }
    } catch (e) {
      inconclusive = e instanceof Error ? e.message : String(e);
    }
  }
  if (inconclusive) return { status: "unknown", zone: null, detail: inconclusive };
  return { status: "unsigned", zone: null, detail: "No DS record was found for the domain or its parents, so the zone isn't signed" };
}

export async function inspectDns(hostname: string, d: DnsLookups): Promise<DnsObservation> {
  const [caaRes, txt, dmarcRes, mx, dnssec] = await Promise.all([
    caa(hostname, d),
    list(() => d.resolveTxt(hostname)),
    dmarc(hostname, d),
    list(() => d.resolveMx(hostname)),
    dnssecStatus(hostname, d.query),
  ]);
  const spf: DnsList<string> = txt.ok ? { ok: true, records: joinTxt(txt.records).filter((t) => /^v=spf1(\s|$)/i.test(t.trim())) } : txt;
  return {
    caa: caaRes,
    spf,
    dmarc: dmarcRes,
    mx: mx.ok ? { ok: true, records: mx.records.map((r) => ({ exchange: r.exchange, priority: r.priority })).sort((a, b) => a.priority - b.priority) } : mx,
    dnssec,
  };
}
