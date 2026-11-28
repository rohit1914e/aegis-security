import forge from "node-forge";

export type Pem = { key: string; cert: string };

function serial() {
  return forge.util.bytesToHex(forge.random.getBytesSync(9)).replace(/^[89a-f]/, "1");
}

const keyCache = new Map<number, forge.pki.rsa.KeyPair>();
/** RSA key generation is slow in pure JS; tests share keys of the same size. */
function keys(bits: number) {
  let k = keyCache.get(bits);
  if (!k) {
    k = forge.pki.rsa.generateKeyPair({ bits, e: 0x10001 });
    keyCache.set(bits, k);
  }
  return k;
}

export function makeCa(name = "Aegis Test Root"): Pem & { forgeCert: forge.pki.Certificate; forgeKey: forge.pki.rsa.PrivateKey } {
  const k = keys(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = k.publicKey;
  cert.serialNumber = serial();
  cert.validity.notBefore = new Date(Date.now() - 86_400_000);
  cert.validity.notAfter = new Date(Date.now() + 3650 * 86_400_000);
  const attrs = [{ name: "commonName", value: name }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: "basicConstraints", cA: true, critical: true },
    { name: "keyUsage", keyCertSign: true, cRLSign: true, critical: true },
  ]);
  cert.sign(k.privateKey, forge.md.sha256.create());
  return { key: forge.pki.privateKeyToPem(k.privateKey), cert: forge.pki.certificateToPem(cert), forgeCert: cert, forgeKey: k.privateKey };
}

/**
 * A server certificate. Signed by `ca` when given, otherwise self-signed.
 * `days` may be negative (already expired) or small (about to expire).
 */
export function makeLeaf(opts: { names: string[]; days?: number; ca?: ReturnType<typeof makeCa>; bits?: number }): Pem {
  const k = keys(opts.bits ?? 2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = k.publicKey;
  cert.serialNumber = serial();
  const days = opts.days ?? 90;
  cert.validity.notBefore = new Date(Date.now() - Math.max(2, -days + 2) * 86_400_000);
  cert.validity.notAfter = new Date(Date.now() + days * 86_400_000);
  cert.setSubject([{ name: "commonName", value: opts.names[0] }]);
  cert.setIssuer(opts.ca ? opts.ca.forgeCert.subject.attributes : [{ name: "commonName", value: opts.names[0] }]);
  cert.setExtensions([
    { name: "basicConstraints", cA: false },
    { name: "keyUsage", digitalSignature: true, keyEncipherment: true },
    { name: "extKeyUsage", serverAuth: true },
    { name: "subjectAltName", altNames: opts.names.map((value) => ({ type: 2, value })) },
  ]);
  cert.sign(opts.ca ? opts.ca.forgeKey : k.privateKey, forge.md.sha256.create());
  return { key: forge.pki.privateKeyToPem(k.privateKey), cert: forge.pki.certificateToPem(cert) };
}
