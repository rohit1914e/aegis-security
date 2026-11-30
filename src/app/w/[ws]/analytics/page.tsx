import type { Metadata } from "next";
import { EmptyState, PageHeader, Panel } from "@/components/app/ui";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { fmtDate } from "@/lib/format";
import { DEDUCTION, SEVERITY_ORDER } from "@/lib/scan/score";

export const metadata: Metadata = { title: "Analytics" };

function Trend({ points }: { points: { score: number; at: Date }[] }) {
  const w = 320, h = 80, pad = 6;
  const xs = (i: number) => pad + (points.length === 1 ? (w - 2 * pad) / 2 : (i * (w - 2 * pad)) / (points.length - 1));
  const ys = (s: number) => pad + ((100 - s) / 100) * (h - 2 * pad);
  const d = points.map((p, i) => `${i ? "L" : "M"}${xs(i).toFixed(1)} ${ys(p.score).toFixed(1)}`).join(" ");
  const label = `Score history: ${points.map((p) => `${p.score} on ${fmtDate(p.at)}`).join(", ")}`;
  return (
    <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={label} className="h-20 w-full">
      <line x1={pad} x2={w - pad} y1={ys(100)} y2={ys(100)} stroke="currentColor" className="text-border" strokeDasharray="3 4" />
      <line x1={pad} x2={w - pad} y1={ys(0)} y2={ys(0)} stroke="currentColor" className="text-border" />
      <path d={d} fill="none" stroke="var(--bronze)" strokeWidth="2" strokeLinejoin="round" />
      {points.map((p, i) => (
        <circle key={i} cx={xs(i)} cy={ys(p.score)} r="3" fill="var(--bronze)" />
      ))}
    </svg>
  );
}

export default async function AnalyticsPage({ params }: PageProps<"/w/[ws]/analytics">) {
  const { ws } = await params;
  const { workspace } = await requireWorkspace(ws);
  const domains = await db.domain.findMany({
    where: { workspaceId: workspace.id },
    orderBy: { hostname: "asc" },
    include: { scans: { where: { status: "COMPLETED" }, orderBy: { finishedAt: "asc" }, take: 30, select: { score: true, finishedAt: true, certDaysLeft: true, id: true } } },
  });
  const withScans = domains.filter((d) => d.scans.length > 0);
  const latestIds = withScans.map((d) => d.scans[d.scans.length - 1].id);
  const findings = latestIds.length ? await db.finding.findMany({ where: { workspaceId: workspace.id, scanId: { in: latestIds } }, select: { severity: true, category: true, deduction: true, title: true, firstSeenAt: true } }) : [];
  const bySeverity = SEVERITY_ORDER.map((s) => ({ s, n: findings.filter((f) => f.severity === s).length }));
  const max = Math.max(1, ...bySeverity.map((b) => b.n));
  const categories = [...new Set(findings.map((f) => f.category))].map((c) => ({ c, lost: findings.filter((f) => f.category === c).reduce((n, f) => n + f.deduction, 0) })).sort((a, b) => b.lost - a.lost);
  const oldest = [...findings].sort((a, b) => a.firstSeenAt.getTime() - b.firstSeenAt.getTime()).slice(0, 5);
  return (
    <>
      <PageHeader title="Analytics" description="Computed from your completed scans. Nothing here is estimated." />
      {withScans.length === 0 ? (
        <EmptyState title="No completed scans yet">Run a scan on a verified domain to see score history and where points are lost.</EmptyState>
      ) : (
        <div className="grid gap-6">
          <div className="grid gap-6 md:grid-cols-2">
            {withScans.map((d) => {
              const last = d.scans[d.scans.length - 1];
              return (
                <Panel key={d.id} title={d.hostname} description={`${d.scans.length} scan${d.scans.length === 1 ? "" : "s"}, latest ${last.score}/100${last.certDaysLeft !== null ? `, certificate expires in ${last.certDaysLeft} days` : ""}`}>
                  <Trend points={d.scans.map((s) => ({ score: s.score ?? 0, at: s.finishedAt ?? new Date() }))} />
                </Panel>
              );
            })}
          </div>
          <div className="grid gap-6 md:grid-cols-2">
            <Panel title="Open findings by severity" description="Latest scan of each domain">
              <ul className="grid gap-2">
                {bySeverity.map(({ s, n }) => (
                  <li key={s} className="grid grid-cols-[5rem_1fr_2rem] items-center gap-3 text-sm">
                    <span>{s[0] + s.slice(1).toLowerCase()}</span>
                    <span className="h-3 rounded bg-muted">
                      <span className="block h-3 rounded bg-bronze" style={{ width: `${(n / max) * 100}%` }} />
                    </span>
                    <span className="tabular text-right">{n}</span>
                  </li>
                ))}
              </ul>
              <p className="mt-3 text-xs text-muted-foreground">Each critical costs {DEDUCTION.CRITICAL} points, high {DEDUCTION.HIGH}, medium {DEDUCTION.MEDIUM}, low {DEDUCTION.LOW}.</p>
            </Panel>
            <Panel title="Where points are lost" description="Points deducted per area, latest scans">
              {categories.length === 0 ? (
                <p className="text-sm text-muted-foreground">No points lost. Nothing to fix.</p>
              ) : (
                <ul className="grid gap-2 text-sm">
                  {categories.map(({ c, lost }) => (
                    <li key={c} className="flex justify-between">
                      <span>{c[0] + c.slice(1).toLowerCase()}</span>
                      <span className="tabular font-semibold">−{lost}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>
          {oldest.length > 0 ? (
            <Panel title="Longest-standing issues" description="Oldest unbroken run of scans in which the problem appeared">
              <ul className="divide-y divide-border text-sm">
                {oldest.map((f, i) => (
                  <li key={i} className="flex justify-between gap-4 py-2 first:pt-0 last:pb-0">
                    <span className="truncate">{f.title}</span>
                    <span className="shrink-0 text-muted-foreground">since {fmtDate(f.firstSeenAt)}</span>
                  </li>
                ))}
              </ul>
            </Panel>
          ) : null}
        </div>
      )}
    </>
  );
}
