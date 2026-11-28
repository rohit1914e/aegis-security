import { X509Certificate } from "node:crypto";
import tls, { type DetailedPeerCertificate, type TLSSocket } from "node:tls";
import { NetError, pinnedLookup, resolveAndVet, type NetContext } from "@/lib/net/context";
import type { CertSummary, LeafCert, LegacyProbe, TlsObservation } from "@/lib/scan/types";

const DAY = 86_400_000;

function name(entity: Record<string, string | string[]> | undefined): string {
  if (!entity) return "";
  const pick = (k: string) => (Array.isArray(entity[k]) ? (entity[k] as string[]).join(", ") : (entity[k] as string | undefined));
  return pick("CN") ?? pick("O") ?? Object.values(entity).flat().join(", ");
}

function summary(c: DetailedPeerCertificate): CertSummary {
  return {
    subject: name(c.subject as never),
    issuer: name(c.issuer as never),
    validFrom: new Date(c.valid_from).toISOString(),
    validTo: new Date(c.valid_to).toISOString(),
    fingerprint256: c.fingerprint256,
    selfIssued: c.fingerprint256 === c.issuerCertificate?.fingerprint256 || JSON.stringify(c.subject) === JSON.stringify(c.issuer),
  };
}

function leafDetails(c: DetailedPeerCertificate, now: number): LeafCert {
  let keyType = "unknown";
  let keyBits: number | null = c.bits ?? null;
  let curve: string | null = null;
  try {
    const x = new X509Certificate(c.raw);
    keyType = x.publicKey.asymmetricKeyType ?? "unknown";
    const d = x.publicKey.asymmetricKeyDetails;
    if (d?.modulusLength) keyBits = d.modulusLength;
    if (d?.namedCurve) {
      curve = d.namedCurve;
      keyBits = /384/.test(d.namedCurve) ? 384 : /521/.test(d.namedCurve) ? 521 : /256|prime256v1/.test(d.namedCurve) ? 256 : keyBits;
    }
    if (keyType === "ed25519") keyBits = 256;
  } catch {
    // Keep what getPeerCertificate reported.
  }
  return {
    ...summary(c),
    subjectAltNames: (c.subjectaltname ?? "")
      .split(",")
      .map((s) => s.trim().replace(/^DNS:/, ""))
      .filter(Boolean),
    serialNumber: c.serialNumber,
    daysLeft: Math.floor((new Date(c.valid_to).getTime() - now) / DAY),
    keyType,
    keyBits,
    curve,
  };
}

function chainOf(leaf: DetailedPeerCertificate): CertSummary[] {
  const out: CertSummary[] = [];
  const seen = new Set<string>();
  let c: DetailedPeerCertificate | undefined = leaf;
  while (c && c.fingerprint256 && !seen.has(c.fingerprint256) && out.length < 8) {
    seen.add(c.fingerprint256);
    out.push(summary(c));
    c = c.issuerCertificate;
  }
  return out;
}

type ConnectOpts = { minVersion?: tls.SecureVersion; maxVersion?: tls.SecureVersion; ciphers?: string; timeoutMs: number };

function connect(hostname: string, pinned: string, family: 4 | 6, ctx: NetContext, o: ConnectOpts): Promise<TLSSocket> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: hostname,
      port: ctx.dialPort(443, hostname),
      servername: hostname,
      lookup: pinnedLookup(pinned, family, hostname, ctx) as never,
      // We inspect the certificate ourselves instead of aborting on the first problem.
      rejectUnauthorized: false,
      ca: ctx.ca ? [...tls.rootCertificates, ...ctx.ca] : undefined,
      minVersion: o.minVersion,
      maxVersion: o.maxVersion,
      ciphers: o.ciphers,
      ALPNProtocols: ["http/1.1"],
    });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new NetError("TIMEOUT", `TLS handshake timed out after ${o.timeoutMs} ms`));
    }, o.timeoutMs);
    socket.once("secureConnect", () => {
      clearTimeout(timer);
      resolve(socket);
    });
    socket.once("error", (e) => {
      clearTimeout(timer);
      socket.destroy();
      reject(e);
    });
  });
}

/** Errors raised by our own TLS stack before the server had a say: these mean "can't tell", not "refused". */
const CLIENT_SIDE = /no protocols available|unsupported protocol|ERR_SSL_NO_PROTOCOLS_AVAILABLE|no ciphers available|ERR_TLS_INVALID_PROTOCOL/i;

async function probeLegacy(hostname: string, pinned: string, family: 4 | 6, ctx: NetContext, timeoutMs: number): Promise<{ legacy: LegacyProbe; detail: string | null }> {
  try {
    const s = await connect(hostname, pinned, family, ctx, {
      minVersion: "TLSv1",
      maxVersion: "TLSv1.1",
      // OpenSSL 3 disables TLS 1.0/1.1 at the default security level; lower it for this probe only.
      ciphers: "DEFAULT:@SECLEVEL=0",
      timeoutMs,
    });
    const protocol = s.getProtocol();
    s.destroy();
    return { legacy: "accepted", detail: `Server completed a ${protocol ?? "legacy"} handshake` };
  } catch (e) {
    const msg = e instanceof Error ? `${(e as NodeJS.ErrnoException).code ?? ""} ${e.message}` : String(e);
    if (CLIENT_SIDE.test(msg)) return { legacy: "unknown", detail: "This scanner's TLS library can't offer TLS 1.0/1.1, so legacy support couldn't be tested" };
    if (e instanceof NetError && e.code === "TIMEOUT") return { legacy: "unknown", detail: "The legacy handshake timed out" };
    return { legacy: "refused", detail: msg.trim().slice(0, 200) };
  }
}

/**
 * Real TLS inspection over node:tls, through the same vetted, pinned address
 * as every other request: negotiated protocol and cipher, the presented chain
 * and whether it validates against the trust store, hostname match, expiry,
 * key strength, and a second handshake offering only TLS 1.0/1.1.
 */
export async function inspectTls(hostname: string, ctx: NetContext, opts: { timeoutMs?: number; now?: number } = {}): Promise<TlsObservation> {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const now = opts.now ?? Date.now();
  let pinned: string;
  let family: 4 | 6;
  try {
    ({ pinned, family } = await resolveAndVet(hostname, ctx));
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }

  let socket: TLSSocket;
  try {
    socket = await connect(hostname, pinned, family, ctx, { timeoutMs });
  } catch (e) {
    return { ok: false, error: `TLS handshake on port 443 failed: ${e instanceof Error ? e.message : String(e)}` };
  }

  try {
    const cert = socket.getPeerCertificate(true);
    if (!cert || !cert.raw) return { ok: false, error: "The server presented no certificate" };
    const identity = tls.checkServerIdentity(hostname, cert);
    const cipher = socket.getCipher();
    const eph = socket.getEphemeralKeyInfo();
    const authError = socket.authorizationError ? String(socket.authorizationError) : null;
    const legacy = await probeLegacy(hostname, pinned, family, ctx, timeoutMs);
    return {
      ok: true,
      address: pinned,
      protocol: socket.getProtocol(),
      cipher: { name: cipher.name, standardName: cipher.standardName },
      ephemeral: eph && "type" in eph && eph.type ? { type: eph.type, name: (eph as { name?: string }).name, size: (eph as { size?: number }).size } : null,
      authorized: socket.authorized,
      authorizationError: authError,
      hostnameMatch: !identity,
      hostnameError: identity ? identity.message : null,
      leaf: leafDetails(cert, now),
      chain: chainOf(cert),
      legacy: legacy.legacy,
      legacyDetail: legacy.detail,
    };
  } finally {
    socket.destroy();
  }
}
