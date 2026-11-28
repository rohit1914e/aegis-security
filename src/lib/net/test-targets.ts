import { checkAddress } from "@/lib/net/ip-policy";
import { defaultNetContext, resolveAddresses, type NetContext } from "@/lib/net/context";

/**
 * Loopback test harness for end-to-end tests ONLY.
 *
 * The Playwright suite runs real scans against local fixture servers. To let it
 * do that without any production bypass, AEGIS_TEST_TARGETS may map names under
 * the reserved `.test` TLD (RFC 6761: never delegated in public DNS, so no real
 * domain can match) to a loopback address and remap ports 80/443 to the
 * fixture servers' ports. Every other hostname keeps the full production
 * policy, including the block on loopback. Anything else in the variable (a
 * non-.test name, a non-loopback target) makes the whole setting be ignored.
 *
 *   AEGIS_TEST_TARGETS='{"hosts":{"shop.aegis-e2e.test":"127.0.0.1"},"ports":{"80":3252,"443":3251}}'
 */
type TestTargets = { hosts: Record<string, string>; ports: Record<string, number> };

let parsed: TestTargets | null | undefined;

export function testTargets(): TestTargets | null {
  if (parsed !== undefined) return parsed;
  parsed = null;
  const raw = process.env.AEGIS_TEST_TARGETS;
  if (!raw) return parsed;
  try {
    const value = JSON.parse(raw) as TestTargets;
    const hostsOk = Object.entries(value.hosts ?? {}).every(
      ([h, ip]) => /^[a-z0-9.-]+\.test$/.test(h) && (ip === "127.0.0.1" || ip === "::1"),
    );
    const portsOk = Object.entries(value.ports ?? {}).every(([from, to]) => ["80", "443"].includes(from) && Number.isInteger(to) && to > 1024 && to < 65536);
    if (!hostsOk || !portsOk || Object.keys(value.hosts ?? {}).length === 0) {
      console.error("[aegis] AEGIS_TEST_TARGETS ignored: only *.test names mapped to loopback are accepted");
      return parsed;
    }
    console.warn(`[aegis] TEST HARNESS ACTIVE: ${Object.keys(value.hosts).join(", ")} resolve to loopback. Never set AEGIS_TEST_TARGETS in production.`);
    parsed = value;
  } catch {
    console.error("[aegis] AEGIS_TEST_TARGETS ignored: not valid JSON");
  }
  return parsed;
}

export function isTestHost(hostname: string): boolean {
  return Boolean(testTargets()?.hosts[hostname]);
}

let ctx: NetContext | null = null;

/** The context every scan uses: production rules, plus the test mapping when (and only when) it is configured. */
export function scannerNetContext(): NetContext {
  const t = testTargets();
  if (!t) return defaultNetContext();
  if (ctx) return ctx;
  const base = defaultNetContext();
  ctx = {
    resolve: async (h) => (t.hosts[h] ? [t.hosts[h]] : resolveAddresses(h)),
    checkAddress: (address, hostname) =>
      t.hosts[hostname] && t.hosts[hostname] === address ? { allowed: true, address } : checkAddress(address),
    allowedPorts: base.allowedPorts,
    dialPort: (port, hostname) => (t.hosts[hostname] ? (t.ports[String(port)] ?? port) : port),
  };
  return ctx;
}
