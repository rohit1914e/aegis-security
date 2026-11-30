import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { EmptyState, PageHeader, Panel, SeverityBadge, Stat } from "@/components/app/ui";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { fmtDateTime, plural } from "@/lib/format";
import { can } from "@/lib/permissions";
import { severityRank } from "@/lib/scan/score";
import { DeleteUpload } from "./delete-button";

export const metadata: Metadata = { title: "Dependency results" };

export default async function DependencyScanPage({ params }: PageProps<"/w/[ws]/dependencies/[id]">) {
  const { ws, id } = await params;
  const { workspace, role } = await requireWorkspace(ws);
  const scan = await db.dependencyScan.findFirst({ where: { id, workspaceId: workspace.id }, include: { findings: true } });
  if (!scan) notFound();
  const findings = [...scan.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || (b.cvssScore ?? 0) - (a.cvssScore ?? 0) || a.packageName.localeCompare(b.packageName));
  return (
    <>
      <PageHeader
        title={scan.project}
        description={
          <>
            {scan.filename}, uploaded {fmtDateTime(scan.createdAt)}. <Link href={`/w/${ws}/dependencies`} className="text-bronze hover:underline">All uploads</Link>
          </>
        }
        actions={can(role, "deps.upload") ? <DeleteUpload slug={ws} id={scan.id} /> : null}
      />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Packages checked" value={scan.packageCount} hint={scan.skipped ? `${scan.skipped} skipped (not pinned)` : undefined} />
        <Stat label="Vulnerabilities" value={scan.vulnCount} />
        <Stat label="New since last upload" value={scan.newCount} />
        <Stat label="Fixed since last upload" value={scan.fixedCount} />
      </div>
      <div className="mt-6">
        {findings.length === 0 ? (
          <EmptyState title="No known vulnerabilities">Every pinned package checked against OSV came back clean.</EmptyState>
        ) : (
          <Panel title={plural(findings.length, "finding")}>
            <ul className="divide-y divide-border">
              {findings.map((f) => (
                <li key={f.id} className="grid gap-1.5 py-4 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-sm font-semibold">{f.packageName}@{f.version}</span>
                    <a href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vulnId)}`} target="_blank" rel="noopener noreferrer" className="font-mono text-xs text-bronze hover:underline">
                      {f.vulnId}
                    </a>
                    {f.cvssScore !== null ? <span className="tabular text-xs text-muted-foreground">CVSS {f.cvssScore.toFixed(1)}</span> : null}
                  </div>
                  <p className="text-sm">{f.summary}</p>
                  <p className="text-xs text-muted-foreground">
                    Severity from {f.severitySource}. {f.fixedVersions.length ? `Fixed in ${f.fixedVersions.slice(0, 4).join(", ")}.` : "No fixed version published."}
                  </p>
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  );
}
