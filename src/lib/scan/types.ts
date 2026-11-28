/**
 * What a scan saw on the wire. Collected by collect.ts (network), stored on the
 * Scan row as JSON, and turned into findings by analyze.ts (pure). Keeping the
 * raw observations means a report can show the evidence behind every finding.
 */

export type Failed = { ok: false; error: string };

export type HttpObservation =
  | {
      ok: true;
      url: string;
      status: number;
      headers: Record<string, string>;
      setCookies: string[];
      hops: { url: string; status: number; address: string }[];
    }
  | Failed;

export type CertSummary = {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  fingerprint256: string;
  selfIssued: boolean;
};

export type LeafCert = CertSummary & {
  subjectAltNames: string[];
  serialNumber: string;
  daysLeft: number;
  keyType: string;
  /** RSA modulus bits, or the EC curve size. */
  keyBits: number | null;
  curve: string | null;
};

export type LegacyProbe = "accepted" | "refused" | "unknown";

export type TlsObservation =
  | {
      ok: true;
      address: string;
      protocol: string | null;
      cipher: { name: string; standardName: string };
      /** Key exchange group or curve, when the server used ephemeral keys. */
      ephemeral: { type: string; name?: string; size?: number } | null;
      authorized: boolean;
      authorizationError: string | null;
      hostnameMatch: boolean;
      hostnameError: string | null;
      leaf: LeafCert;
      chain: CertSummary[];
      /** Whether the server completed a TLS 1.0/1.1 handshake when offered only those. */
      legacy: LegacyProbe;
      legacyDetail: string | null;
    }
  | Failed;

export type DnsList<T> = { ok: true; records: T[] } | Failed;

export type DnssecObservation = {
  status: "validated" | "signed" | "unsigned" | "unknown";
  /** The name where a DS record was found (the signed zone). */
  zone: string | null;
  detail: string;
};

export type DnsObservation = {
  caa: DnsList<{ critical: number; tag: string; value: string }> & { foundAt?: string | null };
  spf: DnsList<string>;
  dmarc: DnsList<string> & { foundAt?: string | null };
  mx: DnsList<{ exchange: string; priority: number }>;
  dnssec: DnssecObservation;
};

export type Observations = {
  hostname: string;
  scannedAt: string;
  addresses: string[];
  /** https://host/ with redirects followed. */
  https: HttpObservation;
  /** http://host/ with redirects followed: does plain HTTP upgrade? */
  http: HttpObservation;
  tls: TlsObservation;
  dns: DnsObservation;
};
