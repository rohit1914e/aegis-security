import { isIP } from "node:net";

export type HostnameResult = { ok: true; hostname: string } | { ok: false; error: string };

/** Names that can never belong to a public site (RFC 6761, 6762, 8375, 9476 and common internal suffixes). */
const SPECIAL_SUFFIXES = [
  "localhost",
  "local",
  "internal",
  "intranet",
  "lan",
  "home",
  "corp",
  "private",
  "home.arpa",
  "arpa",
  "invalid",
  "test",
  "example",
  "onion",
  "alt",
];

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Turns what someone typed ("Shop.Example.com", "https://shop.example.com/path",
 * "bücher.de") into a canonical ASCII hostname, or explains why it can't be scanned.
 * IP literals are refused outright, including the numeric forms the URL parser
 * expands (0x7f.1 becomes 127.0.0.1), because ownership is proved through DNS.
 *
 * `allowTestHost` is only used by the loopback test harness (see test-targets.ts).
 */
export function normalizeHostname(input: string, allowTestHost?: (host: string) => boolean): HostnameResult {
  let raw = input.trim();
  if (!raw) return { ok: false, error: "Enter a domain name, like shop.example.com" };
  if (raw.length > 300) return { ok: false, error: "That name is too long to be a domain" };

  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  if (!hasScheme) raw = `http://${raw}`;

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: "That isn't a valid domain name" };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, error: "Enter a website domain (http or https)" };
  }
  if (url.username || url.password) return { ok: false, error: "Remove the user name and password from the address" };
  if (url.port) return { ok: false, error: "Enter the domain without a port; Aegis scans ports 80 and 443" };

  let host = url.hostname.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);

  if (host.startsWith("[") || isIP(host) !== 0) {
    return { ok: false, error: "Enter a domain name, not an IP address. Ownership is verified through DNS." };
  }
  if (host.length > 253) return { ok: false, error: "That name is too long to be a domain" };

  const labels = host.split(".");
  if (labels.length < 2) return { ok: false, error: "Enter a full domain name, like example.com" };
  if (!labels.every((l) => LABEL.test(l))) {
    return { ok: false, error: "Domain names can only use letters, digits and hyphens" };
  }
  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return { ok: false, error: "That doesn't end in a real top-level domain" };
  }

  if (!allowTestHost?.(host)) {
    for (const suffix of SPECIAL_SUFFIXES) {
      if (host === suffix || host.endsWith(`.${suffix}`)) {
        return { ok: false, error: `.${suffix} names are reserved for private or test use and can't be scanned` };
      }
    }
  }
  return { ok: true, hostname: host };
}

/** The zone apex candidates above a hostname, most specific first: a.b.example.com -> [a.b.example.com, b.example.com, example.com]. */
export function ancestorNames(hostname: string): string[] {
  const labels = hostname.split(".");
  const out: string[] = [];
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join("."));
  return out;
}
