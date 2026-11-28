import { randomUUID } from "node:crypto";
import type { Prisma } from "@/generated/prisma/client";
import type { ScanTrigger } from "@/generated/prisma/enums";
import { emailAlerts, insertAlerts } from "@/lib/alerts";
import { systemDnsLookups, type DnsLookups } from "@/lib/checks/dns";
import { db } from "@/lib/db";
import type { NetContext } from "@/lib/net/context";
import { scannerNetContext } from "@/lib/net/test-targets";
import { analyze, parseSetCookie } from "@/lib/scan/analyze";
import { collect, ScanAborted } from "@/lib/scan/collect";
import { alertsForScan, diffFindings } from "@/lib/scan/diff";
import { scoreFindings } from "@/lib/scan/score";
import type { HttpObservation, Observations } from "@/lib/scan/types";

export class ScanRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanRefused";
  }
}

export type ScanDeps = { net?: NetContext; dns?: DnsLookups; now?: () => Date };

/**
 * Opens a RUNNING scan for a verified domain in this workspace. The partial
 * unique index Scan_one_running_per_domain makes "already running" atomic:
 * two concurrent requests can't both get a scan.
 */
export async function startScan(input: { workspaceId: string; domainId: string; trigger: ScanTrigger; requestedBy?: string | null }): Promise<string> {
  const domain = await db.domain.findFirst({ where: { id: input.domainId, workspaceId: input.workspaceId }, select: { id: true, status: true } });
  if (!domain) throw new ScanRefused("Domain not found");
  if (domain.status !== "VERIFIED") throw new ScanRefused("Verify that you own this domain before scanning it.");
  const id = await insertRunningScan(db, input.workspaceId, input.domainId, input.trigger, input.requestedBy ?? null);
  if (!id) throw new ScanRefused("A scan of this domain is already running.");
  return id;
}

/** INSERT ... ON CONFLICT DO NOTHING against the partial index; null when a scan is already running. */
export async function insertRunningScan(client: Prisma.TransactionClient | typeof db, workspaceId: string, domainId: string, trigger: ScanTrigger, requestedBy: string | null) {
  const rows = await client.$queryRaw<{ id: string }[]>`
    INSERT INTO "Scan" ("id", "workspaceId", "domainId", "status", "trigger", "requestedBy")
    VALUES (${randomUUID()}, ${workspaceId}, ${domainId}, 'RUNNING'::"ScanStatus", ${trigger}::"ScanTrigger", ${requestedBy})
    ON CONFLICT ("domainId") WHERE "status" = 'RUNNING' DO NOTHING
    RETURNING "id"`;
  return rows[0]?.id ?? null;
}

/** Removes secrets and bulk from what's stored: cookie values never leave the scanner. */
export function redactObservations(o: Observations): Observations {
  const page = (p: HttpObservation): HttpObservation =>
    p.ok
      ? {
          ...p,
          headers: Object.fromEntries(Object.entries(p.headers).slice(0, 80).map(([k, v]) => [k, v.slice(0, 2000)])),
          setCookies: p.setCookies.slice(0, 30).map((c) => parseSetCookie(c)?.raw ?? "(unparseable cookie)"),
        }
      : p;
  return { ...o, https: page(o.https), http: page(o.http) };
}

async function failScan(scanId: string, message: string, scheduled: boolean, ctx: { workspaceId: string; domainId: string; hostname: string }) {
  const updated = await db.scan.updateMany({ where: { id: scanId, status: "RUNNING" }, data: { status: "FAILED", error: message.slice(0, 1000), finishedAt: new Date() } });
  if (updated.count && scheduled) {
    const created = await insertAlerts(db, [
      {
        workspaceId: ctx.workspaceId,
        domainId: ctx.domainId,
        kind: "SCAN_FAILED",
        severity: "MEDIUM",
        title: `The scheduled scan of ${ctx.hostname} failed`,
        body: message,
        link: `/scans/${scanId}`,
        dedupKey: `scan-failed:${scanId}`,
      },
    ]);
    await emailAlerts(created);
  }
}

/**
 * Runs a RUNNING scan to completion: collect on the network, analyse, score,
 * diff against the previous completed scan, store findings and alerts in one
 * transaction, then email the alerts.
 */
export async function executeScan(scanId: string, deps: ScanDeps = {}): Promise<"COMPLETED" | "FAILED" | "SKIPPED"> {
  const scan = await db.scan.findUnique({ where: { id: scanId }, include: { domain: true } });
  if (!scan || scan.status !== "RUNNING") return "SKIPPED";
  const { domain } = scan;
  const ctx = { workspaceId: scan.workspaceId, domainId: domain.id, hostname: domain.hostname };
  const scheduled = scan.trigger === "SCHEDULED";

  if (domain.status !== "VERIFIED") {
    await failScan(scanId, "Ownership of this domain is no longer verified, so it wasn't scanned.", scheduled, ctx);
    return "FAILED";
  }

  let observations: Observations;
  try {
    observations = redactObservations(
      await collect(domain.hostname, { net: deps.net ?? scannerNetContext(), dns: deps.dns ?? systemDnsLookups(), now: deps.now }),
    );
  } catch (e) {
    const message = e instanceof ScanAborted ? e.message : `The scan stopped unexpectedly: ${e instanceof Error ? e.message : String(e)}`;
    if (!(e instanceof ScanAborted)) console.error("[scan] unexpected failure", scanId, e);
    await failScan(scanId, message, scheduled, ctx);
    return "FAILED";
  }

  const { score, grade, findings } = scoreFindings(analyze(observations));
  const now = deps.now?.() ?? new Date();

  const created = await db.$transaction(async (tx) => {
    const previous = await tx.scan.findFirst({
      where: { domainId: domain.id, status: "COMPLETED", id: { not: scanId } },
      orderBy: { finishedAt: "desc" },
      select: { id: true, score: true, grade: true, findings: { select: { key: true, severity: true, title: true, firstSeenAt: true } } },
    });
    const prevFindings = previous?.findings ?? null;
    const diff = diffFindings(prevFindings, findings);
    const firstSeen = new Map((prevFindings ?? []).map((f) => [f.key, f.firstSeenAt]));

    // Guarded on RUNNING so a scan the stale-scan reaper already failed can't be resurrected.
    const done = await tx.scan.updateMany({
      where: { id: scanId, status: "RUNNING" },
      data: {
        status: "COMPLETED",
        finishedAt: now,
        score,
        grade,
        observations: observations as unknown as Prisma.InputJsonValue,
        certDaysLeft: observations.tls.ok ? observations.tls.leaf.daysLeft : null,
        previousScanId: previous?.id ?? null,
        newCount: previous ? diff.added.length : 0,
        fixedCount: diff.fixed.length,
      },
    });
    if (done.count === 0) return null;

    await tx.finding.createMany({
      data: findings.map((f) => ({
        scanId,
        workspaceId: scan.workspaceId,
        domainId: domain.id,
        key: f.key,
        category: f.category,
        severity: f.severity,
        title: f.title,
        detail: f.detail,
        evidence: f.evidence ?? null,
        recommendation: f.recommendation,
        deduction: f.deduction,
        firstSeenAt: firstSeen.get(f.key) ?? now,
      })),
    });

    const drafts = alertsForScan({
      workspaceId: scan.workspaceId,
      domainId: domain.id,
      hostname: domain.hostname,
      scan: { id: scanId, score, grade },
      previous: previous && previous.score !== null && previous.grade ? { id: previous.id, score: previous.score, grade: previous.grade } : null,
      diff,
      observations,
    });
    return insertAlerts(tx, drafts);
  });

  if (created === null) return "SKIPPED";
  await emailAlerts(created);
  return "COMPLETED";
}
