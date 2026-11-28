import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { checkAddress, type AddressVerdict } from "@/lib/net/ip-policy";

export class NetError extends Error {
  constructor(
    public code:
      | "INVALID_URL"
      | "PROTOCOL_NOT_ALLOWED"
      | "PORT_NOT_ALLOWED"
      | "CREDENTIALS_IN_URL"
      | "DNS_FAILED"
      | "NO_ADDRESS"
      | "BLOCKED_ADDRESS"
      | "TOO_MANY_REDIRECTS"
      | "CROSS_HOST_REDIRECT"
      | "TIMEOUT"
      | "CONNECTION_FAILED",
    message: string,
  ) {
    super(message);
    this.name = "NetError";
  }
}

/**
 * Everything the scanner needs from the network, as one injectable object.
 * Production uses `defaultNetContext()`; unit tests swap the resolver and the
 * address policy so they can point at servers on 127.0.0.1 without ever
 * weakening the production rules.
 */
export type NetContext = {
  /** A and AAAA records for a hostname. Called exactly once per hop. */
  resolve(hostname: string): Promise<string[]>;
  /** Whether a resolved address may be connected to for this hostname. */
  checkAddress(address: string, hostname: string): AddressVerdict;
  /** Logical ports a URL may use. Always 80 and 443 outside tests. */
  allowedPorts: ReadonlySet<number>;
  /** Maps a logical port to the port actually dialled (identity in production). */
  dialPort(port: number, hostname: string): number;
  /** Extra trusted CA certificates (tests only; production uses Node's bundled roots). */
  ca?: string[];
};

export const STANDARD_PORTS: ReadonlySet<number> = new Set([80, 443]);

let resolver: Resolver | null = null;
function systemResolver(): Resolver {
  if (resolver) return resolver;
  resolver = new Resolver({ timeout: 4000, tries: 2 });
  const custom = (process.env.DNS_RESOLVER ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (custom.length) resolver.setServers(custom);
  return resolver;
}

const EMPTY_CODES = new Set(["ENODATA", "ENOTFOUND", "NXDOMAIN"]);

/**
 * Resolves A and AAAA through DNS (not the hosts file, so a local hosts entry
 * can't redirect a scan). Missing records are fine; a resolver failure on both
 * families is an error.
 */
export async function resolveAddresses(hostname: string, r: Pick<Resolver, "resolve4" | "resolve6"> = systemResolver()): Promise<string[]> {
  const settle = async (fn: () => Promise<string[]>) => {
    try {
      return { ok: true as const, list: await fn() };
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? "";
      return EMPTY_CODES.has(code) ? { ok: true as const, list: [] } : { ok: false as const, code };
    }
  };
  const [a, aaaa] = await Promise.all([settle(() => r.resolve4(hostname)), settle(() => r.resolve6(hostname))]);
  if (!a.ok && !aaaa.ok) throw new NetError("DNS_FAILED", `DNS lookup for ${hostname} failed (${a.code || aaaa.code})`);
  return [...(a.ok ? a.list : []), ...(aaaa.ok ? aaaa.list : [])];
}

let cached: NetContext | null = null;

export function defaultNetContext(): NetContext {
  if (cached) return cached;
  cached = {
    resolve: (h) => resolveAddresses(h),
    checkAddress: (address) => checkAddress(address),
    allowedPorts: STANDARD_PORTS,
    dialPort: (p) => p,
  };
  return cached;
}

/**
 * Resolves a hostname once and vets every address. If any answer is private
 * the whole host is refused: a mixed public/private answer is a classic
 * rebinding setup, and connecting to "the public one" would still let the
 * attacker choose. Returns the address the connection will be pinned to.
 */
export async function resolveAndVet(hostname: string, ctx: NetContext): Promise<{ pinned: string; family: 4 | 6; addresses: string[] }> {
  const literal = isIP(hostname);
  const addresses = literal ? [hostname] : await ctx.resolve(hostname);
  if (addresses.length === 0) throw new NetError("NO_ADDRESS", `${hostname} has no A or AAAA records`);
  for (const address of addresses) {
    const verdict = ctx.checkAddress(address, hostname);
    if (!verdict.allowed) {
      throw new NetError("BLOCKED_ADDRESS", `${hostname} resolves to ${address}, which is ${verdict.reason}. Aegis only connects to public addresses.`);
    }
  }
  // Prefer IPv4: CI runners and many hosts have no IPv6 route.
  const pinned = addresses.find((a) => isIP(a) === 4) ?? addresses[0];
  return { pinned, family: isIP(pinned) === 6 ? 6 : 4, addresses };
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | { address: string; family: number }[], family?: number) => void;

/**
 * A `lookup` for net/tls/http that ignores DNS entirely and answers with the
 * address we already vetted, so a second resolution (DNS rebinding) can never
 * swap the destination. It re-checks the policy as a last line of defence.
 */
export function pinnedLookup(pinned: string, family: 4 | 6, hostname: string, ctx: NetContext) {
  return (_host: string, options: unknown, callback: LookupCallback) => {
    const cb = (typeof options === "function" ? options : callback) as LookupCallback;
    const verdict = ctx.checkAddress(pinned, hostname);
    if (!verdict.allowed) {
      const err = new NetError("BLOCKED_ADDRESS", `Refused to connect to ${pinned}: ${verdict.reason}`) as unknown as NodeJS.ErrnoException;
      cb(err, "", 0);
      return;
    }
    const wantsAll = typeof options === "object" && options !== null && (options as { all?: boolean }).all;
    if (wantsAll) cb(null, [{ address: pinned, family }]);
    else cb(null, pinned, family);
  };
}
