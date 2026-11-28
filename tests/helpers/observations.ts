import type { DnsObservation, HttpObservation, Observations, TlsObservation } from "@/lib/scan/types";

/** Response headers of a well-configured site: no header findings at all. */
export const GOOD_HEADERS: Record<string, string> = {
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=()",
  server: "nginx",
};

export function goodTls(overrides: Partial<Extract<TlsObservation, { ok: true }>> = {}): TlsObservation {
  return {
    ok: true,
    address: "93.184.215.14",
    protocol: "TLSv1.3",
    cipher: { name: "TLS_AES_128_GCM_SHA256", standardName: "TLS_AES_128_GCM_SHA256" },
    ephemeral: { type: "ECDH", name: "X25519", size: 253 },
    authorized: true,
    authorizationError: null,
    hostnameMatch: true,
    hostnameError: null,
    leaf: {
      subject: "shop.example.com",
      issuer: "R11",
      validFrom: "2026-10-01T00:00:00.000Z",
      validTo: "2027-01-29T00:00:00.000Z",
      fingerprint256: "AA:BB",
      selfIssued: false,
      subjectAltNames: ["shop.example.com"],
      serialNumber: "01",
      daysLeft: 62,
      keyType: "ec",
      keyBits: 256,
      curve: "prime256v1",
    },
    chain: [],
    legacy: "refused",
    legacyDetail: null,
    ...overrides,
  } as TlsObservation;
}

export function goodDns(overrides: Partial<DnsObservation> = {}): DnsObservation {
  return {
    caa: { ok: true, foundAt: "example.com", records: [{ critical: 0, tag: "issue", value: "letsencrypt.org" }] },
    spf: { ok: true, records: ["v=spf1 include:_spf.mail.example.net -all"] },
    dmarc: { ok: true, foundAt: "shop.example.com", records: ["v=DMARC1; p=reject; rua=mailto:d@example.com"] },
    mx: { ok: true, records: [{ exchange: "mx1.mail.example.net", priority: 10 }] },
    dnssec: { status: "validated", zone: "example.com", detail: "ok" },
    ...overrides,
  };
}

export function page(headers: Record<string, string> = GOOD_HEADERS, setCookies: string[] = [], url = "https://shop.example.com/"): HttpObservation {
  return { ok: true, url, status: 200, headers, setCookies, hops: [{ url, status: 200, address: "93.184.215.14" }] };
}

/** A clean scan of shop.example.com, with any part replaced. */
export function observations(over: Partial<Observations> = {}): Observations {
  return {
    hostname: "shop.example.com",
    scannedAt: "2026-11-28T10:00:00.000Z",
    addresses: ["93.184.215.14"],
    https: page(),
    http: {
      ok: true,
      url: "https://shop.example.com/",
      status: 200,
      headers: GOOD_HEADERS,
      setCookies: [],
      hops: [
        { url: "http://shop.example.com/", status: 301, address: "93.184.215.14" },
        { url: "https://shop.example.com/", status: 200, address: "93.184.215.14" },
      ],
    },
    tls: goodTls(),
    dns: goodDns(),
    ...over,
  };
}
