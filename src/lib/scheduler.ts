import { db } from "@/lib/db";
import { executeScan, insertRunningScan, type ScanDeps } from "@/lib/scan/run";
import { recheckOwnership, RECHECK_HOURS, type VerifyDeps } from "@/lib/verify";

/** Scans still RUNNING after this long were interrupted (process restart, crash) and are failed. */
export const STALE_MINUTES = 15;
export const SCAN_INTERVALS = [6, 12, 24, 72, 168] as const;

/**
 * Claims domains whose scheduled scan is due and opens a RUNNING scan for each,
 * in one transaction. FOR UPDATE SKIP LOCKED means two workers (or a worker and
 * the cron route) running at the same moment claim disjoint sets, and the
 * partial unique index means a manual scan already in flight is never doubled.
 */
export async function claimDueScans(limit: number, now = new Date()): Promise<string[]> {
  return db.$transaction(async (tx) => {
    const due = await tx.$queryRaw<{ id: string; workspaceId: string; scanIntervalHours: number }[]>`
      SELECT d."id", d."workspaceId", d."scanIntervalHours"
      FROM "Domain" d
      WHERE d."status" = 'VERIFIED' AND d."scanIntervalHours" IS NOT NULL AND d."nextScanAt" <= ${now}
      ORDER BY d."nextScanAt"
      LIMIT ${limit}
      FOR UPDATE SKIP LOCKED`;
    const scanIds: string[] = [];
    for (const d of due) {
      await tx.domain.update({ where: { id: d.id }, data: { nextScanAt: new Date(now.getTime() + d.scanIntervalHours * 3_600_000) } });
      const id = await insertRunningScan(tx, d.workspaceId, d.id, "SCHEDULED", null);
      if (id) scanIds.push(id);
    }
    return scanIds;
  });
}

/** Claims verified domains whose ownership re-check is due, stamping lastCheckedAt so nobody else takes them. */
export async function claimDueRechecks(limit: number, now = new Date()): Promise<string[]> {
  const cutoff = new Date(now.getTime() - RECHECK_HOURS * 3_600_000);
  return db.$transaction(async (tx) => {
    const due = await tx.$queryRaw<{ id: string }[]>`
      SELECT "id" FROM "Domain"
      WHERE "status" = 'VERIFIED' AND ("lastCheckedAt" IS NULL OR "lastCheckedAt" < ${cutoff})
      ORDER BY "lastCheckedAt" NULLS FIRST
      LIMIT ${limit}
      FOR UPDATE SKIP LOCKED`;
    if (due.length) await tx.domain.updateMany({ where: { id: { in: due.map((d) => d.id) } }, data: { lastCheckedAt: now } });
    return due.map((d) => d.id);
  });
}

export async function failStaleScans(now = new Date()): Promise<number> {
  const res = await db.scan.updateMany({
    where: { status: "RUNNING", startedAt: { lt: new Date(now.getTime() - STALE_MINUTES * 60_000) } },
    data: { status: "FAILED", finishedAt: now, error: "The scan was interrupted before it finished." },
  });
  return res.count;
}

export type TickResult = { staleFailed: number; rechecked: Record<string, number>; scans: Record<string, number> };

/** One scheduler pass. Called by scripts/worker.ts on a loop and by POST /api/cron/tick. */
export async function tick(opts: { limit?: number; scanDeps?: ScanDeps; verifyDeps?: VerifyDeps; now?: Date } = {}): Promise<TickResult> {
  const limit = opts.limit ?? 5;
  const result: TickResult = { staleFailed: await failStaleScans(opts.now), rechecked: {}, scans: {} };
  for (const id of await claimDueRechecks(limit, opts.now)) {
    const r = await recheckOwnership(id, opts.verifyDeps);
    result.rechecked[r] = (result.rechecked[r] ?? 0) + 1;
  }
  for (const id of await claimDueScans(limit, opts.now)) {
    const r = await executeScan(id, opts.scanDeps);
    result.scans[r] = (result.scans[r] ?? 0) + 1;
  }
  return result;
}
