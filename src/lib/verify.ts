import { randomBytes } from "node:crypto";
import { Resolver } from "node:dns/promises";
import type { Domain } from "@/generated/prisma/client";
import { emailAlerts, insertAlerts } from "@/lib/alerts";
import { db } from "@/lib/db";
import type { NetContext } from "@/lib/net/context";
import { safeGet } from "@/lib/net/safe-request";
import { scannerNetContext } from "@/lib/net/test-targets";

export const TXT_PREFIX = "aegis-site-verification=";
export const FILE_PATH = "/.well-known/aegis-verification.txt";
/** Consecutive failed re-checks before ownership lapses (absorbs a transient DNS or hosting blip). */
export const LAPSE_AFTER = 3;
/** How often verified domains are re-checked. */
export const RECHECK_HOURS = 24;

export const txtRecordName = (hostname: string) => `_aegis-challenge.${hostname}`;
export const verificationValue = (token: string) => `${TXT_PREFIX}${token}`;
export const newVerificationToken = () => randomBytes(16).toString("hex");

export type VerifyDeps = { net?: NetContext; resolveTxt?: (name: string) => Promise<string[][]> };
export type VerifyResult = { ok: true } | { ok: false; reason: string };

function systemTxt() {
  const r = new Resolver({ timeout: 4000, tries: 2 });
  const custom = (process.env.DNS_RESOLVER ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (custom.length) r.setServers(custom);
  return (name: string) => r.resolveTxt(name);
}

/**
 * Proves control of the domain right now:
 *  - DNS_TXT: a TXT record at _aegis-challenge.<host> equal to aegis-site-verification=<token>;
 *  - HTTP_FILE: /.well-known/aegis-verification.txt served by the host itself
 *    (https first, then http; redirects may not leave the hostname, so an open
 *    redirect elsewhere can't be used to claim someone else's site).
 */
export async function checkOwnership(domain: Pick<Domain, "hostname" | "verificationMethod" | "verificationToken">, deps: VerifyDeps = {}): Promise<VerifyResult> {
  const expected = verificationValue(domain.verificationToken);
  if (domain.verificationMethod === "DNS_TXT") {
    const name = txtRecordName(domain.hostname);
    try {
      const records = (await (deps.resolveTxt ?? systemTxt())(name)).map((chunks) => chunks.join("").trim());
      if (records.includes(expected)) return { ok: true };
      return { ok: false, reason: records.length ? `TXT records exist at ${name}, but none matches the expected value.` : `No TXT record found at ${name}.` };
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ENODATA" || code === "ENOTFOUND") return { ok: false, reason: `No TXT record found at ${name}. DNS changes can take a few minutes to appear.` };
      return { ok: false, reason: `The DNS lookup for ${name} failed (${code ?? "error"}). Try again shortly.` };
    }
  }

  const net = deps.net ?? scannerNetContext();
  let lastReason = "";
  for (const scheme of ["https", "http"]) {
    const url = `${scheme}://${domain.hostname}${FILE_PATH}`;
    try {
      const res = await safeGet(url, { ctx: net, sameHostOnly: true, maxBytes: 4096, timeoutMs: 8000, maxRedirects: 3 });
      if (res.status !== 200) {
        lastReason = `${url} answered ${res.status}.`;
        continue;
      }
      const lines = res.body.toString("utf8").split(/\r?\n/).map((l) => l.trim());
      if (lines.includes(expected)) return { ok: true };
      lastReason = `${url} was found but doesn't contain the expected line.`;
    } catch (e) {
      lastReason = `${url}: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  return { ok: false, reason: lastReason };
}

/** The owner asked to verify (or re-verify) now. Scoped to the workspace. */
export async function verifyDomain(workspaceId: string, domainId: string, deps: VerifyDeps = {}): Promise<VerifyResult> {
  const domain = await db.domain.findFirst({ where: { id: domainId, workspaceId } });
  if (!domain) return { ok: false, reason: "Domain not found." };
  const result = await checkOwnership(domain, deps);
  const now = new Date();
  if (result.ok) {
    await db.domain.update({
      where: { id: domain.id },
      data: {
        status: "VERIFIED",
        verifiedAt: now,
        lastCheckedAt: now,
        verifyFailures: 0,
        lastVerifyError: null,
        nextScanAt: domain.scanIntervalHours ? (domain.nextScanAt ?? now) : null,
      },
    });
  } else {
    await db.domain.update({ where: { id: domain.id }, data: { lastCheckedAt: now, lastVerifyError: result.reason.slice(0, 500) } });
  }
  return result;
}

/**
 * Periodic re-check of a verified domain. Ownership lapses after LAPSE_AFTER
 * consecutive failures; a lapsed domain is never scanned until re-verified.
 */
export async function recheckOwnership(domainId: string, deps: VerifyDeps = {}): Promise<"ok" | "failed" | "lapsed" | "skipped"> {
  const domain = await db.domain.findUnique({ where: { id: domainId } });
  if (!domain || domain.status !== "VERIFIED") return "skipped";
  const result = await checkOwnership(domain, deps);
  const now = new Date();
  if (result.ok) {
    await db.domain.update({ where: { id: domain.id }, data: { lastCheckedAt: now, verifyFailures: 0, lastVerifyError: null } });
    return "ok";
  }
  const failures = domain.verifyFailures + 1;
  const lapse = failures >= LAPSE_AFTER;
  await db.domain.update({
    where: { id: domain.id },
    data: { lastCheckedAt: now, verifyFailures: failures, lastVerifyError: result.reason.slice(0, 500), ...(lapse ? { status: "LAPSED" } : {}) },
  });
  if (!lapse) return "failed";
  const created = await insertAlerts(db, [
    {
      workspaceId: domain.workspaceId,
      domainId: domain.id,
      kind: "VERIFICATION_LAPSED",
      severity: "HIGH",
      title: `Ownership of ${domain.hostname} could no longer be verified`,
      body: `The last ${LAPSE_AFTER} checks failed (${result.reason}). Scans are paused until you verify the domain again.`,
      link: `/domains/${domain.id}`,
      dedupKey: `lapsed:${domain.id}:${domain.verifiedAt?.toISOString() ?? "never"}`,
    },
  ]);
  await emailAlerts(created);
  return "lapsed";
}
