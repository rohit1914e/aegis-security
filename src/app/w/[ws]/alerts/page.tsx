import type { Metadata } from "next";
import Link from "next/link";
import { EmptyState, PageHeader, SeverityBadge } from "@/components/app/ui";
import { requireWorkspace } from "@/lib/auth";
import { KIND_LABEL } from "@/lib/alerts";
import { db } from "@/lib/db";
import { ago } from "@/lib/format";
import { MarkAllRead, MarkRead } from "./alert-actions";

export const metadata: Metadata = { title: "Alerts" };

export default async function AlertsPage({ params }: PageProps<"/w/[ws]/alerts">) {
  const { ws } = await params;
  const { workspace } = await requireWorkspace(ws);
  const alerts = await db.alert.findMany({ where: { workspaceId: workspace.id }, orderBy: { createdAt: "desc" }, take: 100, include: { domain: { select: { hostname: true } } } });
  const unread = alerts.filter((a) => !a.readAt).length;
  return (
    <>
      <PageHeader title="Alerts" description="Raised by scans, certificate checks, ownership re-checks and dependency uploads. Each condition alerts once." actions={<MarkAllRead slug={ws} disabled={unread === 0} />} />
      {alerts.length === 0 ? (
        <EmptyState title="Nothing to report">When a scan finds something new or a certificate is close to expiring, it shows up here.</EmptyState>
      ) : (
        <ul className="grid gap-3">
          {alerts.map((a) => (
            <li key={a.id} className={`rounded-xl border p-4 ${a.readAt ? "border-border bg-card/60" : "border-bronze/40 bg-card"}`}>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={a.severity} />
                <span className="text-xs uppercase tracking-wide text-muted-foreground">{KIND_LABEL[a.kind]}</span>
                {a.domain ? <span className="font-mono text-xs text-muted-foreground">{a.domain.hostname}</span> : null}
                <span className="ml-auto text-xs text-muted-foreground">{ago(a.createdAt)}</span>
              </div>
              <p className="mt-2 font-semibold">{a.title}</p>
              <p className="mt-1 text-sm text-muted-foreground">{a.body}</p>
              <div className="mt-3 flex items-center gap-2">
                {a.link && a.link.startsWith(`/w/${ws}/`) ? (
                  <Link href={a.link} className="text-sm text-bronze hover:underline">
                    View details
                  </Link>
                ) : null}
                <MarkRead slug={ws} id={a.id} read={Boolean(a.readAt)} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
