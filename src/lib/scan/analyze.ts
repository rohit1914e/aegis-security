import type { FindingCategory, Severity } from "@/generated/prisma/enums";
import type { HttpObservation, Observations } from "@/lib/scan/types";

export type FindingDraft = {
  key: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  detail: string;
  evidence?: string;
  recommendation: string;
};

const HALF_YEAR = 15_552_000;

/** Turns raw observations into findings. Pure and deterministic, so every rule is unit-testable. */
export function analyze(o: Observations): FindingDraft[] {
  const out: FindingDraft[] = [];
  const add = (f: FindingDraft) => out.push(f);

  transport(o, add);
  const page = o.https.ok ? o.https : o.http.ok ? o.http : null;
  if (page) {
    headers(page, o.https.ok, add);
    cookies(page, o.https.ok, add);
  }
  tlsRules(o, add);
  dnsRules(o, add);
  return out;
}

type Add = (f: FindingDraft) => void;
type OkHttp = Extract<HttpObservation, { ok: true }>;

function transport(o: Observations, add: Add) {
  if (!o.https.ok) {
    add({
      key: "transport.https.unavailable",
      category: "TRANSPORT",
      severity: "CRITICAL",
      title: "HTTPS isn't available",
      detail: `Requesting https://${o.hostname}/ failed, so visitors can't reach the site securely.`,
      evidence: o.https.error,
      recommendation: "Serve the site over HTTPS on port 443 with a certificate from a public CA (for example Let's Encrypt).",
    });
  } else if (o.https.url.startsWith("http://")) {
    add({
      key: "transport.https.downgrade",
      category: "TRANSPORT",
      severity: "HIGH",
      title: "HTTPS redirects back to plain HTTP",
      detail: "The HTTPS site redirects visitors to an unencrypted URL.",
      evidence: o.https.hops.map((h) => `${h.status} ${h.url}`).join("\n"),
      recommendation: "Make every redirect target an https:// URL.",
    });
  }
  if (o.http.ok && !o.http.url.startsWith("https://")) {
    add({
      key: "transport.http.no-upgrade",
      category: "TRANSPORT",
      severity: "HIGH",
      title: "Plain HTTP isn't redirected to HTTPS",
      detail: `http://${o.hostname}/ answers without sending visitors to HTTPS, so first visits and old links travel unencrypted.`,
      evidence: o.http.hops.map((h) => `${h.status} ${h.url}`).join("\n"),
      recommendation: "Answer every plain-HTTP request with a 301 redirect to the same path on https://.",
    });
  }
}

function headers(page: OkHttp, secure: boolean, add: Add) {
  const h = page.headers;
  const evidence = (name: string) => (h[name] ? `${name}: ${h[name]}` : `${name}: (not sent)`);

  if (secure) {
    const hsts = h["strict-transport-security"];
    if (!hsts) {
      add({
        key: "headers.hsts.missing",
        category: "HEADERS",
        severity: "HIGH",
        title: "Strict-Transport-Security is missing",
        detail: "Without HSTS, a network attacker can strip HTTPS on a visitor's first request or after they type the bare domain.",
        evidence: evidence("strict-transport-security"),
        recommendation: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
      });
    } else {
      const m = /(?:^|;)\s*max-age\s*=\s*"?(\d+)"?/i.exec(hsts);
      if (!m) {
        add({
          key: "headers.hsts.invalid",
          category: "HEADERS",
          severity: "MEDIUM",
          title: "Strict-Transport-Security has no valid max-age",
          detail: "Browsers ignore an HSTS header without a max-age directive.",
          evidence: evidence("strict-transport-security"),
          recommendation: "Use Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        });
      } else if (Number(m[1]) === 0) {
        add({
          key: "headers.hsts.disabled",
          category: "HEADERS",
          severity: "HIGH",
          title: "Strict-Transport-Security is switched off",
          detail: "max-age=0 tells browsers to forget the site's HSTS policy.",
          evidence: evidence("strict-transport-security"),
          recommendation: "Set max-age to at least 31536000 (one year).",
        });
      } else {
        if (Number(m[1]) < HALF_YEAR) {
          add({
            key: "headers.hsts.short",
            category: "HEADERS",
            severity: "LOW",
            title: "Strict-Transport-Security max-age is short",
            detail: `max-age=${m[1]} seconds is under six months, so protection lapses for visitors who don't return often.`,
            evidence: evidence("strict-transport-security"),
            recommendation: "Raise max-age to 31536000 (one year) or more.",
          });
        }
        if (!/includesubdomains/i.test(hsts)) {
          add({
            key: "headers.hsts.no-subdomains",
            category: "HEADERS",
            severity: "INFO",
            title: "HSTS doesn't cover subdomains",
            detail: "Subdomains can still be reached over plain HTTP, which also lets cookies scoped to the parent domain leak.",
            evidence: evidence("strict-transport-security"),
            recommendation: "Add includeSubDomains once every subdomain serves HTTPS.",
          });
        }
      }
    }
  }

  const cspHeader = h["content-security-policy"];
  const csp = parseCsp(cspHeader ?? "");
  if (!cspHeader) {
    const reportOnly = Boolean(h["content-security-policy-report-only"]);
    add({
      key: reportOnly ? "headers.csp.report-only" : "headers.csp.missing",
      category: "HEADERS",
      severity: "MEDIUM",
      title: reportOnly ? "Content-Security-Policy is only in report-only mode" : "Content-Security-Policy is missing",
      detail: reportOnly
        ? "A report-only policy records violations but blocks nothing, so injected scripts still run."
        : "Without a CSP, any script injected into a page (XSS) runs with full access to the page and its cookies.",
      evidence: reportOnly ? evidence("content-security-policy-report-only") : evidence("content-security-policy"),
      recommendation: "Start with default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none' and allow only the origins you use.",
    });
  } else {
    const scripts = csp.get("script-src") ?? csp.get("default-src");
    if (!scripts) {
      add({
        key: "headers.csp.no-script-policy",
        category: "HEADERS",
        severity: "LOW",
        title: "Content-Security-Policy doesn't restrict scripts",
        detail: "The policy has neither script-src nor default-src, so scripts may load from anywhere.",
        evidence: evidence("content-security-policy"),
        recommendation: "Add default-src 'self' (or a specific script-src).",
      });
    } else {
      const hasNonceOrHash = scripts.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
      const strictDynamic = scripts.includes("'strict-dynamic'");
      if (scripts.some((s) => s === "*" || s === "http:" || s === "https:" || s === "data:")) {
        add({
          key: "headers.csp.permissive-scripts",
          category: "HEADERS",
          severity: "MEDIUM",
          title: "Content-Security-Policy allows scripts from any origin",
          detail: "A wildcard or scheme-only source (*, https:, data:) lets an attacker load script from a host they control.",
          evidence: evidence("content-security-policy"),
          recommendation: "List the exact origins that serve your scripts, or use nonces with 'strict-dynamic'.",
        });
      }
      if (scripts.includes("'unsafe-inline'") && !hasNonceOrHash && !strictDynamic) {
        add({
          key: "headers.csp.unsafe-inline",
          category: "HEADERS",
          severity: "LOW",
          title: "Content-Security-Policy allows inline scripts",
          detail: "'unsafe-inline' without a nonce or hash means injected <script> tags still execute, which removes most of CSP's XSS protection.",
          evidence: evidence("content-security-policy"),
          recommendation: "Replace 'unsafe-inline' with per-request nonces or script hashes.",
        });
      }
      if (scripts.includes("'unsafe-eval'")) {
        add({
          key: "headers.csp.unsafe-eval",
          category: "HEADERS",
          severity: "LOW",
          title: "Content-Security-Policy allows eval()",
          detail: "'unsafe-eval' lets strings be executed as code, which turns many injection bugs into script execution.",
          evidence: evidence("content-security-policy"),
          recommendation: "Remove 'unsafe-eval' and refactor code that relies on eval or new Function.",
        });
      }
    }
  }

  const xfo = (h["x-frame-options"] ?? "").trim().toUpperCase();
  if (!csp.has("frame-ancestors") && xfo !== "DENY" && xfo !== "SAMEORIGIN") {
    add({
      key: "headers.framing.missing",
      category: "HEADERS",
      severity: "MEDIUM",
      title: "Pages can be framed by other sites",
      detail: "Neither X-Frame-Options nor CSP frame-ancestors is set, so another site can embed these pages and trick visitors into clicking (clickjacking).",
      evidence: `${evidence("x-frame-options")}\ncontent-security-policy frame-ancestors: ${csp.has("frame-ancestors") ? "set" : "(not set)"}`,
      recommendation: "Send X-Frame-Options: DENY, or Content-Security-Policy: frame-ancestors 'none' (or 'self').",
    });
  }

  if ((h["x-content-type-options"] ?? "").trim().toLowerCase() !== "nosniff") {
    add({
      key: "headers.nosniff.missing",
      category: "HEADERS",
      severity: "LOW",
      title: "X-Content-Type-Options: nosniff is missing",
      detail: "Browsers may guess a response's type, so an uploaded file can be run as script or stylesheet.",
      evidence: evidence("x-content-type-options"),
      recommendation: "Send X-Content-Type-Options: nosniff on every response.",
    });
  }

  const rp = (h["referrer-policy"] ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
    .pop();
  if (!rp) {
    add({
      key: "headers.referrer.missing",
      category: "HEADERS",
      severity: "LOW",
      title: "Referrer-Policy is missing",
      detail: "The site relies on each browser's default for how much of the page URL is sent to other sites.",
      evidence: evidence("referrer-policy"),
      recommendation: "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).",
    });
  } else if (rp === "unsafe-url") {
    add({
      key: "headers.referrer.unsafe",
      category: "HEADERS",
      severity: "MEDIUM",
      title: "Referrer-Policy sends full URLs everywhere",
      detail: "unsafe-url sends the full URL, including paths and query strings, to every site, even over plain HTTP.",
      evidence: evidence("referrer-policy"),
      recommendation: "Use strict-origin-when-cross-origin.",
    });
  } else if (rp === "no-referrer-when-downgrade" || rp === "origin-when-cross-origin") {
    add({
      key: "headers.referrer.weak",
      category: "HEADERS",
      severity: "LOW",
      title: "Referrer-Policy leaks full URLs to other sites",
      detail: `${rp} sends more of the page URL to third parties than the modern default.`,
      evidence: evidence("referrer-policy"),
      recommendation: "Use strict-origin-when-cross-origin.",
    });
  }

  if (!h["permissions-policy"]) {
    add({
      key: "headers.permissions.missing",
      category: "HEADERS",
      severity: "LOW",
      title: "Permissions-Policy is missing",
      detail: "Embedded content and injected scripts can ask for powerful features such as the camera, microphone or location.",
      evidence: evidence("permissions-policy"),
      recommendation: "Send Permissions-Policy: camera=(), microphone=(), geolocation=() and allow only what the site uses.",
    });
  }

  if (h["x-powered-by"]) {
    add({
      key: "headers.disclosure.powered-by",
      category: "HEADERS",
      severity: "LOW",
      title: "X-Powered-By reveals the server stack",
      detail: "Advertising the framework and version helps attackers pick known exploits.",
      evidence: evidence("x-powered-by"),
      recommendation: "Remove the X-Powered-By header.",
    });
  }
  if (/\d+\.\d+/.test(h["server"] ?? "")) {
    add({
      key: "headers.disclosure.server-version",
      category: "HEADERS",
      severity: "INFO",
      title: "Server header includes a version number",
      detail: "The exact server version makes it easier to match the site against published vulnerabilities.",
      evidence: evidence("server"),
      recommendation: "Configure the server to send only its product name, or nothing.",
    });
  }
}

export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  // Only the first policy in a comma-separated list is considered; extra policies can only tighten it.
  for (const part of value.split(",")[0].split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (!name) continue;
    const key = name.toLowerCase();
    if (!out.has(key)) out.set(key, sources.map((s) => (s.startsWith("'") ? s.toLowerCase() : s)));
  }
  return out;
}

export type ParsedCookie = { name: string; secure: boolean; httpOnly: boolean; sameSite: string | null; raw: string };

export function parseSetCookie(raw: string): ParsedCookie | null {
  const [pair, ...attrs] = raw.split(";");
  const eq = pair.indexOf("=");
  const name = (eq >= 0 ? pair.slice(0, eq) : pair).trim();
  if (!name) return null;
  const flags = new Map<string, string>();
  for (const a of attrs) {
    const [k, ...v] = a.split("=");
    flags.set(k.trim().toLowerCase(), v.join("=").trim());
  }
  return {
    name,
    secure: flags.has("secure"),
    httpOnly: flags.has("httponly"),
    sameSite: flags.has("samesite") ? (flags.get("samesite") || "").toLowerCase() : null,
    // Never store the cookie's value in evidence.
    raw: [`${name}=…`, ...attrs.map((a) => a.trim())].join("; "),
  };
}

const cookieKey = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "_")
    .slice(0, 40);

function cookies(page: OkHttp, secure: boolean, add: Add) {
  for (const raw of page.setCookies.slice(0, 30)) {
    const c = parseSetCookie(raw);
    if (!c) continue;
    const k = `cookies.${cookieKey(c.name)}`;
    if (secure && c.sameSite === "none" && !c.secure) {
      add({
        key: `${k}.samesite-none-insecure`,
        category: "COOKIES",
        severity: "MEDIUM",
        title: `Cookie ${c.name} is SameSite=None without Secure`,
        detail: "Browsers reject SameSite=None cookies that aren't Secure, and the cookie can travel over plain HTTP.",
        evidence: c.raw,
        recommendation: "Add the Secure attribute.",
      });
    } else if (secure && !c.secure) {
      add({
        key: `${k}.no-secure`,
        category: "COOKIES",
        severity: "MEDIUM",
        title: `Cookie ${c.name} isn't marked Secure`,
        detail: "The browser will also send this cookie over plain HTTP, where it can be read or changed on the network.",
        evidence: c.raw,
        recommendation: "Add the Secure attribute to every cookie set over HTTPS.",
      });
    }
    if (!c.httpOnly) {
      add({
        key: `${k}.no-httponly`,
        category: "COOKIES",
        severity: "LOW",
        title: `Cookie ${c.name} is readable by JavaScript`,
        detail: "Without HttpOnly, a cross-site scripting bug can read this cookie. That matters most for session cookies.",
        evidence: c.raw,
        recommendation: "Add HttpOnly unless client-side code genuinely needs to read the cookie.",
      });
    }
    if (c.sameSite === null) {
      add({
        key: `${k}.no-samesite`,
        category: "COOKIES",
        severity: "LOW",
        title: `Cookie ${c.name} has no SameSite attribute`,
        detail: "Browsers fall back to their own default, which varies; an explicit value documents how the cookie behaves on cross-site requests.",
        evidence: c.raw,
        recommendation: "Set SameSite=Lax (or Strict for sensitive cookies).",
      });
    }
  }
}

const CIPHER_BROKEN = /RC4|3DES|DES-CBC|NULL|EXPORT|MD5|anon/i;

function tlsRules(o: Observations, add: Add) {
  const t = o.tls;
  if (!t.ok) {
    if (o.https.ok) {
      add({
        key: "tls.handshake.failed",
        category: "TLS",
        severity: "HIGH",
        title: "The TLS handshake couldn't be inspected",
        detail: "HTTPS answered, but a direct TLS connection on port 443 failed.",
        evidence: t.error,
        recommendation: "Check the server's TLS configuration and that port 443 is reachable.",
      });
    }
    return;
  }
  const leaf = t.leaf;
  const certEvidence = `Subject: ${leaf.subject}\nIssuer: ${leaf.issuer}\nValid until: ${leaf.validTo}\nNames: ${leaf.subjectAltNames.join(", ") || "(none)"}`;

  if (leaf.daysLeft < 0) {
    add({
      key: "tls.cert.expired",
      category: "TLS",
      severity: "CRITICAL",
      title: "The certificate has expired",
      detail: `It expired ${Math.abs(leaf.daysLeft)} day(s) ago. Browsers show a full-page warning.`,
      evidence: certEvidence,
      recommendation: "Renew the certificate now and automate renewal (ACME).",
    });
  } else {
    const window = leaf.daysLeft <= 7 ? 7 : leaf.daysLeft <= 14 ? 14 : leaf.daysLeft <= 30 ? 30 : null;
    if (window) {
      add({
        key: `tls.cert.expires-${window}d`,
        category: "TLS",
        severity: window === 7 ? "HIGH" : window === 14 ? "MEDIUM" : "LOW",
        title: `The certificate expires within ${window} days`,
        detail: `${leaf.daysLeft} day(s) left, on ${leaf.validTo.slice(0, 10)}.`,
        evidence: certEvidence,
        recommendation: "Renew it, and check that automatic renewal is working.",
      });
    }
  }

  if (!t.hostnameMatch) {
    add({
      key: "tls.cert.hostname-mismatch",
      category: "TLS",
      severity: "CRITICAL",
      title: "The certificate doesn't cover this hostname",
      detail: `The certificate isn't valid for ${o.hostname}, so browsers refuse the connection.`,
      evidence: `${t.hostnameError ?? ""}\n${certEvidence}`.trim(),
      recommendation: `Issue a certificate whose subject alternative names include ${o.hostname}.`,
    });
  }

  const err = t.authorizationError;
  if (!t.authorized && err && err !== "CERT_HAS_EXPIRED" && err !== "ERR_TLS_CERT_ALTNAME_INVALID") {
    const selfSigned = /SELF_SIGNED/.test(err);
    const incomplete = /UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT/.test(err);
    add({
      key: selfSigned ? "tls.cert.self-signed" : incomplete ? "tls.cert.incomplete-chain" : "tls.cert.untrusted",
      category: "TLS",
      severity: incomplete ? "HIGH" : "CRITICAL",
      title: selfSigned
        ? "The certificate is self-signed"
        : incomplete
          ? "The certificate chain is incomplete"
          : "The certificate isn't trusted",
      detail: selfSigned
        ? "No public certificate authority vouches for this certificate, so browsers show a warning."
        : incomplete
          ? "The server doesn't send the intermediate certificate(s), so some clients can't build a path to a trusted root."
          : `The chain doesn't validate against the public trust store (${err}).`,
      evidence: `${err}\nChain sent: ${t.chain.map((c) => c.subject).join(" <- ")}`,
      recommendation: incomplete ? "Configure the server to send the full chain (leaf plus intermediates)." : "Use a certificate from a publicly trusted CA.",
    });
  }

  const weakKey = (leaf.keyType === "rsa" && (leaf.keyBits ?? 0) < 2048) || (leaf.keyType === "ec" && (leaf.keyBits ?? 0) < 256);
  if (weakKey) {
    add({
      key: "tls.cert.weak-key",
      category: "TLS",
      severity: "HIGH",
      title: "The certificate key is too small",
      detail: `A ${leaf.keyBits}-bit ${leaf.keyType.toUpperCase()} key is below current minimums (RSA 2048, EC 256).`,
      evidence: certEvidence,
      recommendation: "Reissue the certificate with an RSA 2048+ or ECDSA P-256 key.",
    });
  }

  if (t.legacy === "accepted") {
    add({
      key: "tls.protocol.legacy",
      category: "TLS",
      severity: "HIGH",
      title: "TLS 1.0 or 1.1 is still accepted",
      detail: "These versions are deprecated (RFC 8996) and lack modern protections.",
      evidence: t.legacyDetail ?? undefined,
      recommendation: "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.",
    });
  } else if (t.legacy === "unknown") {
    add({
      key: "tls.protocol.legacy-untested",
      category: "TLS",
      severity: "INFO",
      title: "Legacy TLS support couldn't be tested",
      detail: t.legacyDetail ?? "The TLS 1.0/1.1 probe was inconclusive.",
      recommendation: "No action needed unless you know the server still enables TLS 1.0/1.1.",
    });
  }

  if (t.protocol === "TLSv1.2") {
    add({
      key: "tls.protocol.no-tls13",
      category: "TLS",
      severity: "LOW",
      title: "TLS 1.3 isn't supported",
      detail: "The server negotiated TLS 1.2 although this scanner offered TLS 1.3.",
      evidence: `Negotiated ${t.protocol} with ${t.cipher.standardName || t.cipher.name}`,
      recommendation: "Enable TLS 1.3 alongside TLS 1.2.",
    });
  }

  const cipher = t.cipher.standardName || t.cipher.name;
  if (CIPHER_BROKEN.test(cipher)) {
    add({
      key: "tls.cipher.weak",
      category: "TLS",
      severity: "HIGH",
      title: "A broken cipher was negotiated",
      detail: `${cipher} is considered broken.`,
      evidence: cipher,
      recommendation: "Allow only AEAD ciphers (AES-GCM, ChaCha20-Poly1305).",
    });
  } else if (t.protocol === "TLSv1.2") {
    if (!/^(ECDHE|DHE)|TLS_(ECDHE|DHE)_/.test(cipher) && !/^(ECDHE|DHE)/.test(t.cipher.name)) {
      add({
        key: "tls.cipher.no-forward-secrecy",
        category: "TLS",
        severity: "MEDIUM",
        title: "The connection has no forward secrecy",
        detail: "With static RSA key exchange, anyone who later obtains the server key can decrypt recorded traffic.",
        evidence: cipher,
        recommendation: "Prefer ECDHE key exchange.",
      });
    }
    if (!/GCM|CHACHA20|CCM/i.test(cipher)) {
      add({
        key: "tls.cipher.cbc",
        category: "TLS",
        severity: "LOW",
        title: "A CBC-mode cipher was negotiated",
        detail: "CBC suites in TLS 1.2 have a history of padding-oracle attacks.",
        evidence: cipher,
        recommendation: "Prefer AES-GCM or ChaCha20-Poly1305 suites.",
      });
    }
  }
}

function dnsRules(o: Observations, add: Add) {
  const d = o.dns;
  const receivesMail = d.mx.ok && d.mx.records.some((r) => r.exchange && r.exchange !== ".");
  const failed = (what: string, error: string) =>
    add({
      key: `dns.${what}.lookup-failed`,
      category: "DNS",
      severity: "INFO",
      title: `The ${what.toUpperCase()} lookup failed`,
      detail: "The record couldn't be checked on this scan.",
      evidence: error,
      recommendation: "Usually transient. If it repeats, check the domain's name servers.",
    });

  if (!d.caa.ok) failed("caa", d.caa.error);
  else if (d.caa.records.length === 0) {
    add({
      key: "dns.caa.missing",
      category: "DNS",
      severity: "LOW",
      title: "No CAA record limits which CAs may issue certificates",
      detail: "Any certificate authority may issue a certificate for this domain.",
      evidence: "CAA: (none found for the name or its parents)",
      recommendation: 'Publish CAA records for the CAs you use, e.g. 0 issue "letsencrypt.org".',
    });
  }

  if (!d.mx.ok) failed("mx", d.mx.error);
  else if (!receivesMail) {
    add({
      key: "dns.mx.none",
      category: "DNS",
      severity: "INFO",
      title: "The domain doesn't receive email",
      detail: d.mx.records.length ? "It publishes a null MX record (RFC 7505)." : "There's no MX record.",
      recommendation: d.mx.records.length
        ? "Good. Pair the null MX with v=spf1 -all and a DMARC p=reject record to stop spoofing."
        : 'If the domain never handles mail, publish a null MX (0 ".") with v=spf1 -all so it can\'t be spoofed.',
    });
  }

  if (!d.spf.ok) failed("spf", d.spf.error);
  else if (d.spf.records.length === 0) {
    add({
      key: "dns.spf.missing",
      category: "DNS",
      severity: receivesMail ? "MEDIUM" : "LOW",
      title: "No SPF record",
      detail: "Receiving servers can't tell which hosts may send mail for this domain, which makes spoofing easier.",
      evidence: "TXT v=spf1: (none)",
      recommendation: receivesMail ? "Publish an SPF record listing your mail senders, ending in -all or ~all." : "Publish v=spf1 -all.",
    });
  } else if (d.spf.records.length > 1) {
    add({
      key: "dns.spf.multiple",
      category: "DNS",
      severity: "MEDIUM",
      title: "More than one SPF record",
      detail: "RFC 7208 requires exactly one; with several, SPF evaluation fails (permerror) and mail may be rejected or spoofable.",
      evidence: d.spf.records.join("\n"),
      recommendation: "Merge them into a single v=spf1 record.",
    });
  } else {
    const spf = d.spf.records[0];
    const terms = spf.toLowerCase().split(/\s+/);
    const all = terms.find((t) => /^[+?~-]?all$/.test(t));
    if (all === "all" || all === "+all") {
      add({
        key: "dns.spf.pass-all",
        category: "DNS",
        severity: "HIGH",
        title: "SPF allows every server to send as this domain",
        detail: "+all authorises the whole internet, which defeats SPF entirely.",
        evidence: spf,
        recommendation: "End the record with -all (or ~all while testing).",
      });
    } else if (all === "?all") {
      add({
        key: "dns.spf.neutral-all",
        category: "DNS",
        severity: "LOW",
        title: "SPF ends in ?all (neutral)",
        detail: "Mail from unlisted servers is treated as neither pass nor fail.",
        evidence: spf,
        recommendation: "Use -all once all your senders are listed.",
      });
    } else if (!all && !terms.some((t) => t.startsWith("redirect="))) {
      add({
        key: "dns.spf.no-all",
        category: "DNS",
        severity: "LOW",
        title: "SPF has no closing all mechanism",
        detail: "Without -all or ~all, the result for unlisted servers defaults to neutral.",
        evidence: spf,
        recommendation: "End the record with -all or ~all.",
      });
    }
  }

  if (!d.dmarc.ok) failed("dmarc", d.dmarc.error);
  else if (d.dmarc.records.length === 0) {
    add({
      key: "dns.dmarc.missing",
      category: "DNS",
      severity: receivesMail ? "MEDIUM" : "LOW",
      title: "No DMARC policy",
      detail: "Receivers have no instruction for mail that fails SPF/DKIM, so spoofed mail claiming to be from this domain is often delivered.",
      evidence: `TXT _dmarc.${o.hostname}: (none)`,
      recommendation: "Publish _dmarc TXT v=DMARC1; p=quarantine; rua=mailto:… and move to p=reject.",
    });
  } else {
    const rec = d.dmarc.records[0];
    const tags = new Map(
      rec
        .split(";")
        .map((p) => p.trim().split("="))
        .filter((p) => p.length === 2)
        .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()]),
    );
    const inherited = d.dmarc.foundAt && d.dmarc.foundAt !== o.hostname;
    const policy = inherited ? (tags.get("sp") ?? tags.get("p")) : tags.get("p");
    if (!tags.get("p") || !["none", "quarantine", "reject"].includes(tags.get("p")!)) {
      add({
        key: "dns.dmarc.invalid",
        category: "DNS",
        severity: "MEDIUM",
        title: "The DMARC record has no valid policy",
        detail: "A DMARC record without a valid p= tag is ignored by receivers.",
        evidence: rec,
        recommendation: "Set p=quarantine or p=reject.",
      });
    } else if (policy === "none") {
      add({
        key: "dns.dmarc.monitor-only",
        category: "DNS",
        severity: "LOW",
        title: "DMARC is in monitoring mode (p=none)",
        detail: `${inherited ? `The policy inherited from ${d.dmarc.foundAt}` : "The policy"} asks receivers to deliver failing mail anyway.`,
        evidence: rec,
        recommendation: "Review the aggregate reports, then move to p=quarantine and p=reject.",
      });
    }
  }

  if (d.dnssec.status === "unsigned") {
    add({
      key: "dns.dnssec.unsigned",
      category: "DNS",
      severity: "LOW",
      title: "DNSSEC isn't enabled",
      detail: "DNS answers for this domain aren't signed, so a resolver can be fed forged records.",
      evidence: d.dnssec.detail,
      recommendation: "Enable DNSSEC at your DNS host and publish the DS record at your registrar.",
    });
  } else if (d.dnssec.status === "unknown") {
    add({
      key: "dns.dnssec.unknown",
      category: "DNS",
      severity: "INFO",
      title: "DNSSEC status couldn't be determined",
      detail: d.dnssec.detail,
      recommendation: "No action needed; it will be retried on the next scan.",
    });
  }
}
