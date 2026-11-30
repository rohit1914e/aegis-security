import type { Metadata } from "next";
import Link from "next/link";
import { EmptyState, PageHeader, Panel, SeverityBadge, Stat } from "@/components/app/ui";
import { Shield } from "@/components/shield";
import { Button } from "@/components/ui/button";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { ago, plural } from "@/lib/format";
import { SEVERITY_ORDER } from "@/lib/scan/score";

export const metadata: Metadata = { title: "Overview" };

export default async function OverviewPage({ params }: PageProps<"/w/[ws]">) {
  const { ws } = await params;
  const { workspace } = await requireWorkspace(ws);
  const domains = await db.domain.findMany({
    where: { workspaceId: workspace.id },
    orderBy: { hostname: "asc" },
    include: { scans: { where: { status: "COMPLETED" }, orderBy: { finishedAt: "desc" }, take: 1, include: { findings: { select: { severity: true } } } } },
  });
  const [alerts, deps] = await Promise.all([
    db.alert.findMany({ where: { workspaceId: workspace.id }, orderBy: { createdAt: "desc" }, take: 5 }),
    db.dependencyScan.findMany({ where: { workspaceId: workspace.id }, orderBy: { createdAt: "desc" }, distinct: ["project"], include: { findings: { select: { severity: true } } } }),
  ]);
  const scanned = domains.filter((d) => d.scans[0]);
  const avg = scanned.length ? Math.round(scanned.reduce((s, d) => s + (d.scans[0].score ?? 0), 0) / scanned.length) : null;
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<(typeof SEVERITY_ORDER)[number], number>;
  for (const d of scanned) for (const f of d.scans[0].findings) counts[f.severity]++;
  const vulns = deps.reduce((n, d) => n + d.findings.length, 0);

  if (domains.length === 0 && deps.length === 0) {
    return (
      <>
        <PageHeader title="Overview" description={`Everything Aegis knows about ${workspace.name}.`} />
        <EmptyState title="Start by adding a domain" action={<Button asChild><Link href={`/w/${ws}/domains`}>Add a domain</Link></Button>}>
          Aegis only scans sites you can prove you own. Add one, publish the verification record, and the first scan runs in seconds.
        </EmptyState>
      </>
    );
  }
  return (
    <>
      <PageHeader title="Overview" description={`Everything Aegis knows about ${workspace.name}.`} />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Stat label="Average score" value={avg === null ? "No scans yet" : `${avg}/100`} hint={`${plural(scanned.length, "scanned domain")} of ${domains.length}`} />
        <Stat label="Open critical or high" value={counts.CRITICAL + counts.HIGH} hint="Across the latest scan of each domain" />
        <Stat label="Other findings" value={counts.MEDIUM + counts.LOW + counts.INFO} hint="Medium, low and informational" />
        <Stat label="Vulnerable dependencies" value={vulns} hint={deps.length ? `In ${plural(deps.length, "project")}` : "No lockfiles uploaded"} />
      </div>
      <div className="mt-6 grid gap-6 lg:grid-cols-[1.4fr_1fr]">
        <Panel title="Domains" actions={<Link href={`/w/${ws}/domains`} className="text-sm text-bronze hover:underline">All domains</Link>}>
          <ul className="grid gap-2">
            {domains.map((d) => {
              const s = d.scans[0];
              return (
                <li key={d.id}>
                  <Link href={`/w/${ws}/domains/${d.id}`} className="flex items-center gap-3 rounded-lg p-2 hover:bg-muted/40">
                    <Shield grade={s?.grade} score={s?.score} size={36} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-mono text-sm font-medium">{d.hostname}</span>
                      <span className="text-xs text-muted-foreground">{s?.finishedAt ? `Scanned ${ago(s.finishedAt)}` : d.status === "VERIFIED" ? "Not scanned yet" : "Not verified"}</span>
                    </span>
                    {s ? <span className="tabular text-sm font-semibold">{s.score}/100</span> : null}
                  </Link>
                </li>
              );
            })}
          </ul>
        </Panel>
        <Panel title="Recent alerts" actions={<Link href={`/w/${ws}/alerts`} className="text-sm text-bronze hover:underline">All alerts</Link>}>
          {alerts.length === 0 ? (
            <p className="text-sm text-muted-foreground">No alerts yet. They appear when a scan finds something new, a certificate nears expiry, or ownership lapses.</p>
          ) : (
            <ul className="grid gap-3">
              {alerts.map((a) => (
                <li key={a.id} className="grid gap-1">
                  <span className="flex items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    <span className="truncate text-sm font-medium">{a.title}</span>
                  </span>
                  <span className="text-xs text-muted-foreground">{ago(a.createdAt)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}
