import { inspectDns, systemDnsLookups, type DnsLookups } from "@/lib/checks/dns";
import { inspectTls } from "@/lib/checks/tls";
import { NetError, resolveAndVet, type NetContext } from "@/lib/net/context";
import { safeGet } from "@/lib/net/safe-request";
import type { HttpObservation, Observations } from "@/lib/scan/types";

export type CollectDeps = { net: NetContext; dns?: DnsLookups; now?: () => Date };

/** A scan that must not run at all, e.g. the domain now points at a private address. */
export class ScanAborted extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanAborted";
  }
}

async function fetchPage(url: string, net: NetContext): Promise<HttpObservation> {
  try {
    const r = await safeGet(url, { ctx: net, maxBytes: 256 * 1024, timeoutMs: 12_000 });
    return { ok: true, url: r.url, status: r.status, headers: r.headers, setCookies: r.setCookies, hops: r.hops };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Runs every network check for one hostname. The address policy is applied up
 * front: if the domain resolves to anything private, nothing else is attempted.
 * Individual checks that fail are recorded as failed observations, not thrown.
 */
export async function collect(hostname: string, deps: CollectDeps): Promise<Observations> {
  const now = deps.now?.() ?? new Date();
  let addresses: string[];
  try {
    addresses = (await resolveAndVet(hostname, deps.net)).addresses;
  } catch (e) {
    if (e instanceof NetError) throw new ScanAborted(e.message);
    throw e;
  }
  const [https, http, tls, dns] = await Promise.all([
    fetchPage(`https://${hostname}/`, deps.net),
    fetchPage(`http://${hostname}/`, deps.net),
    inspectTls(hostname, deps.net, { now: now.getTime() }),
    inspectDns(hostname, deps.dns ?? systemDnsLookups()),
  ]);
  return { hostname, scannedAt: now.toISOString(), addresses, https, http, tls, dns };
}
