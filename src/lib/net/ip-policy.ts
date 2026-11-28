import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

/**
 * Which addresses Aegis will ever open a connection to.
 *
 * IPv4 is a blocklist of every IANA special-purpose range plus the private,
 * shared (CGNAT) and cloud-metadata space. IPv6 is an allowlist: only global
 * unicast (2000::/3) is reachable, minus the special blocks inside it. That
 * rules out loopback, link-local, unique-local (fc00::/7, where cloud metadata
 * like fd00:ec2::254 lives), multicast, NAT64 and IPv4-compatible forms
 * without having to enumerate them. IPv4-mapped IPv6 (::ffff:a.b.c.d) is
 * judged by the IPv4 address it carries, since that is where a socket would
 * actually connect.
 */

type Range = { cidr: [ipaddr.IPv4 | ipaddr.IPv6, number]; reason: string };

const v4 = (cidr: string, reason: string): Range => ({ cidr: ipaddr.IPv4.parseCIDR(cidr), reason });
const v6 = (cidr: string, reason: string): Range => ({ cidr: ipaddr.IPv6.parseCIDR(cidr), reason });

const BLOCKED_V4: Range[] = [
  v4("0.0.0.0/8", "the 'this network' range"),
  v4("10.0.0.0/8", "a private network"),
  v4("100.64.0.0/10", "carrier-grade NAT space"),
  v4("127.0.0.0/8", "loopback"),
  v4("169.254.0.0/16", "link-local (includes the cloud metadata service 169.254.169.254)"),
  v4("172.16.0.0/12", "a private network"),
  v4("192.0.0.0/24", "IETF protocol assignments"),
  v4("192.0.2.0/24", "documentation space"),
  v4("192.31.196.0/24", "AS112 anycast"),
  v4("192.52.193.0/24", "AMT anycast"),
  v4("192.88.99.0/24", "the deprecated 6to4 relay range"),
  v4("192.168.0.0/16", "a private network"),
  v4("192.175.48.0/24", "AS112 anycast"),
  v4("198.18.0.0/15", "benchmarking space"),
  v4("198.51.100.0/24", "documentation space"),
  v4("203.0.113.0/24", "documentation space"),
  v4("224.0.0.0/4", "multicast"),
  v4("240.0.0.0/4", "reserved space (includes broadcast)"),
];

const GLOBAL_UNICAST_V6 = ipaddr.IPv6.parseCIDR("2000::/3");
const BLOCKED_V6: Range[] = [
  v6("2001::/23", "IETF protocol assignments (Teredo, benchmarking, ORCHID)"),
  v6("2001:db8::/32", "documentation space"),
  v6("2002::/16", "6to4 tunnelling"),
  v6("3ffe::/16", "the retired 6bone range"),
  v6("3fff::/20", "documentation space"),
];

export type AddressVerdict = { allowed: true; address: string } | { allowed: false; address: string; reason: string };

/** Judges one literal address. Anything that isn't a well-formed IP is refused. */
export function checkAddress(raw: string): AddressVerdict {
  const address = raw.trim();
  // node:net is strict (no octal, hex or shortened IPv4 forms); ipaddr.js alone is lenient.
  const family = isIP(address);
  if (family === 0) return { allowed: false, address, reason: "not a valid IP address" };

  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.parse(address);
  } catch {
    return { allowed: false, address, reason: "not a valid IP address" };
  }

  if (parsed.kind() === "ipv6") {
    const ip6 = parsed as ipaddr.IPv6;
    if (ip6.isIPv4MappedAddress()) {
      const inner = checkAddress(ip6.toIPv4Address().toString());
      return inner.allowed ? { allowed: true, address } : { allowed: false, address, reason: `${inner.reason} (IPv4-mapped)` };
    }
    if (!ip6.match(GLOBAL_UNICAST_V6)) {
      return { allowed: false, address, reason: describeNonGlobalV6(ip6) };
    }
    for (const r of BLOCKED_V6) {
      if (ip6.match(r.cidr as [ipaddr.IPv6, number])) return { allowed: false, address, reason: r.reason };
    }
    return { allowed: true, address };
  }

  const ip4 = parsed as ipaddr.IPv4;
  for (const r of BLOCKED_V4) {
    if (ip4.match(r.cidr as [ipaddr.IPv4, number])) return { allowed: false, address, reason: r.reason };
  }
  return { allowed: true, address };
}

function describeNonGlobalV6(ip: ipaddr.IPv6): string {
  switch (ip.range()) {
    case "loopback":
      return "loopback";
    case "unspecified":
      return "the unspecified address";
    case "linkLocal":
      return "link-local";
    case "uniqueLocal":
      return "a private network (unique local, includes cloud metadata endpoints)";
    case "multicast":
      return "multicast";
    case "rfc6052":
    case "rfc6145":
      return "NAT64 translation space";
    case "ipv4Mapped":
      return "IPv4-mapped space";
    default:
      return "outside public IPv6 unicast space";
  }
}

export function isPublicAddress(address: string): boolean {
  return checkAddress(address).allowed;
}
