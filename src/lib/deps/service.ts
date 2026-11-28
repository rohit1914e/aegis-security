import type { Prisma } from "@/generated/prisma/client";
import type { Severity } from "@/generated/prisma/enums";
import { emailAlerts, insertAlerts } from "@/lib/alerts";
import { db } from "@/lib/db";
import { fixedVersions, httpOsvClient, osvRecord, rate, type OsvClient, type OsvRecord } from "@/lib/deps/osv";
import { parseManifest, type Pkg } from "@/lib/deps/parse";
import { severityRank } from "@/lib/scan/score";

const CACHE_HOURS = 24;
const DETAIL_CONCURRENCY = 8;

/** Vulnerability records, from the cache when fresh, otherwise from OSV.dev (then cached). */
async function loadRecords(ids: string[], osv: OsvClient): Promise<Map<string, OsvRecord>> {
  const out = new Map<string, OsvRecord>();
  if (ids.length === 0) return out;
  const fresh = new Date(Date.now() - CACHE_HOURS * 3_600_000);
  const cached = await db.osvVulnerability.findMany({ where: { id: { in: ids }, fetchedAt: { gte: fresh } } });
  for (const c of cached) {
    const parsed = osvRecord.safeParse(c.data);
    if (parsed.success) out.set(c.id, parsed.data);
  }
  const missing = ids.filter((id) => !out.has(id));
  for (let i = 0; i < missing.length; i += DETAIL_CONCURRENCY) {
    const batch = missing.slice(i, i + DETAIL_CONCURRENCY);
    const records = await Promise.all(batch.map((id) => osv.getVuln(id)));
    for (const r of records) out.set(r.id, r);
    await Promise.all(
      records.map((r) =>
        db.osvVulnerability.upsert({
          where: { id: r.id },
          create: { id: r.id, data: r as Prisma.InputJsonValue, fetchedAt: new Date() },
          update: { data: r as Prisma.InputJsonValue, fetchedAt: new Date() },
        }),
      ),
    );
  }
  return out;
}

export type DepFindingDraft = {
  packageName: string;
  version: string;
  ecosystem: string;
  vulnId: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  cvssScore: number | null;
  cvssVector: string | null;
  severitySource: string;
  fixedVersions: string[];
};

export const depKey = (f: { packageName: string; version: string; vulnId: string }) => `${f.packageName}@${f.version}:${f.vulnId}`;

/** Every known vulnerability affecting the given exact package versions, according to OSV.dev. */
export async function findVulnerabilities(pkgs: Pkg[], osv: OsvClient = httpOsvClient()): Promise<DepFindingDraft[]> {
  const idsPerPkg = await osv.queryBatch(pkgs);
  const records = await loadRecords([...new Set(idsPerPkg.flat())], osv);
  const out: DepFindingDraft[] = [];
  pkgs.forEach((pkg, i) => {
    for (const id of idsPerPkg[i]) {
      const r = records.get(id);
      if (!r || r.withdrawn) continue;
      const rated = rate(r, pkg);
      out.push({
        packageName: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        vulnId: r.id,
        aliases: (r.aliases ?? []).slice(0, 20),
        summary: (r.summary || r.details?.split("\n")[0] || "No summary published").slice(0, 500),
        severity: rated.severity,
        cvssScore: rated.score,
        cvssVector: rated.vector,
        severitySource: rated.source,
        fixedVersions: fixedVersions(r, pkg).slice(0, 10),
      });
    }
  });
  return out.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.packageName.localeCompare(b.packageName));
}

export async function runDependencyScan(
  input: { workspaceId: string; project: string; filename: string; content: string; uploadedBy: string | null },
  osv: OsvClient = httpOsvClient(),
): Promise<string> {
  const parsed = parseManifest(input.filename, input.content);
  const findings = await findVulnerabilities(parsed.packages, osv);

  const { scanId, created } = await db.$transaction(async (tx) => {
    const previous = await tx.dependencyScan.findFirst({
      where: { workspaceId: input.workspaceId, project: input.project },
      orderBy: { createdAt: "desc" },
      select: { id: true, findings: { select: { packageName: true, version: true, vulnId: true } } },
    });
    const before = new Set((previous?.findings ?? []).map(depKey));
    const now = new Set(findings.map(depKey));
    const added = previous ? findings.filter((f) => !before.has(depKey(f))) : [];
    const fixedCount = previous ? [...before].filter((k) => !now.has(k)).length : 0;

    const scan = await tx.dependencyScan.create({
      data: {
        workspaceId: input.workspaceId,
        project: input.project,
        filename: input.filename.split(/[\\/]/).pop()!.slice(0, 120),
        ecosystem: parsed.ecosystem,
        packageCount: parsed.packages.length,
        skipped: parsed.skipped,
        vulnCount: findings.length,
        newCount: added.length,
        fixedCount,
        uploadedBy: input.uploadedBy,
        findings: { create: findings },
      },
    });

    // The first upload of a project alerts on serious findings; later ones on anything new.
    const alertable = previous ? added : findings.filter((f) => severityRank(f.severity) <= severityRank("HIGH"));
    if (alertable.length === 0) return { scanId: scan.id, created: [] };
    const worst = alertable[0].severity;
    const created = await insertAlerts(tx, [
      {
        workspaceId: input.workspaceId,
        domainId: null,
        kind: "NEW_VULNERABILITY",
        severity: worst,
        title: previous
          ? `${alertable.length} new known vulnerabilit${alertable.length === 1 ? "y" : "ies"} in ${input.project}`
          : `${alertable.length} serious known vulnerabilit${alertable.length === 1 ? "y" : "ies"} in ${input.project}`,
        body: alertable
          .slice(0, 15)
          .map((f) => `- ${f.packageName}@${f.version}: ${f.vulnId} (${f.severity.toLowerCase()})${f.fixedVersions.length ? `, fixed in ${f.fixedVersions.join(", ")}` : ""}`)
          .join("\n"),
        link: `/dependencies/${scan.id}`,
        dedupKey: `deps:${scan.id}`,
      },
    ]);
    return { scanId: scan.id, created };
  });
  await emailAlerts(created);
  return scanId;
}
