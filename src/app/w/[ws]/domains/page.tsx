import type { Metadata } from "next";
import Link from "next/link";
import { EmptyState, PageHeader, Panel } from "@/components/app/ui";
import { Shield } from "@/components/shield";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { ago } from "@/lib/format";
import { can } from "@/lib/permissions";
import { INTERVAL_LABEL } from "@/lib/scheduler-config";
import { AddDomainForm } from "./add-domain-form";

export const metadata: Metadata = { title: "Domains" };

const STATUS: Record<string, { label: string; className: string }> = {
  PENDING: { label: "Awaiting verification", className: "text-sev-medium" },
  VERIFIED: { label: "Verified", className: "text-ok" },
  LAPSED: { label: "Ownership lapsed", className: "text-sev-critical" },
};

export default async function DomainsPage({ params }: PageProps<"/w/[ws]/domains">) {
  const { ws } = await params;
  const { workspace, role } = await requireWorkspace(ws);
  const domains = await db.domain.findMany({
    where: { workspaceId: workspace.id },
    orderBy: { hostname: "asc" },
    include: { scans: { where: { status: "COMPLETED" }, orderBy: { finishedAt: "desc" }, take: 1, select: { score: true, grade: true, finishedAt: true } } },
  });
  const canManage = can(role, "domains.manage");
  return (
    <>
      <PageHeader title="Domains" description="Each domain is scanned only after you prove you control it, and ownership is re-checked every day." />
      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <section aria-label="Your domains">
          {domains.length === 0 ? (
            <EmptyState title="No domains yet">{canManage ? "Add your first domain with the form. You'll get a verification record to publish." : "An owner or editor can add domains."}</EmptyState>
          ) : (
            <ul className="grid gap-3">
              {domains.map((d) => {
                const last = d.scans[0];
                return (
                  <li key={d.id}>
                    <Link href={`/w/${ws}/domains/${d.id}`} className="flex items-center gap-4 rounded-xl border border-border bg-card p-4 hover:border-bronze/40">
                      <Shield grade={last?.grade} score={last?.score} size={40} />
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-mono font-medium">{d.hostname}</p>
                        <p className="mt-0.5 text-sm text-muted-foreground">
                          <span className={STATUS[d.status].className}>{STATUS[d.status].label}</span>
                          {last?.finishedAt ? `, last scanned ${ago(last.finishedAt)}` : d.status === "VERIFIED" ? ", not scanned yet" : ""}
                        </p>
                      </div>
                      <div className="hidden text-right text-sm text-muted-foreground sm:block">
                        {d.scanIntervalHours ? INTERVAL_LABEL[d.scanIntervalHours] ?? `Every ${d.scanIntervalHours} h` : "Manual scans"}
                        {last ? <p className="tabular font-semibold text-foreground">{last.score}/100</p> : null}
                      </div>
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
        {canManage ? (
          <Panel title="Add a domain">
            <AddDomainForm slug={ws} />
          </Panel>
        ) : null}
      </div>
    </>
  );
}
