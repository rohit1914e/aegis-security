import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { AutoRefresh } from "@/components/app/auto-refresh";
import { EmptyState, PageHeader, Panel } from "@/components/app/ui";
import { Shield } from "@/components/shield";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { ago, fmtDateTime, until } from "@/lib/format";
import { can } from "@/lib/permissions";
import { FILE_PATH, LAPSE_AFTER, txtRecordName, verificationValue } from "@/lib/verify";
import { DeleteDomainButton, ScanNowButton, ScheduleSelect, VerificationSteps } from "./domain-controls";

export const metadata: Metadata = { title: "Domain" };

export default async function DomainPage({ params }: PageProps<"/w/[ws]/domains/[id]">) {
  const { ws, id } = await params;
  const { workspace, role } = await requireWorkspace(ws);
  const domain = await db.domain.findFirst({
    where: { id, workspaceId: workspace.id },
    include: { scans: { orderBy: { startedAt: "desc" }, take: 30 } },
  });
  if (!domain) notFound();
  const canManage = can(role, "domains.manage");
  const canScan = can(role, "scans.run");
  const running = domain.scans.some((s) => s.status === "RUNNING");
  const latest = domain.scans.find((s) => s.status === "COMPLETED");
  const verified = domain.status === "VERIFIED";

  return (
    <>
      <AutoRefresh active={running} everyMs={3000} />
      <p className="mb-2 text-sm">
        <Link href={`/w/${ws}/domains`} className="text-muted-foreground hover:text-foreground">
          Domains
        </Link>
      </p>
      <PageHeader
        title={domain.hostname}
        description={
          verified
            ? `Ownership verified ${domain.verifiedAt ? ago(domain.verifiedAt) : ""}, re-checked ${domain.lastCheckedAt ? ago(domain.lastCheckedAt) : "never"}.`
            : domain.status === "LAPSED"
              ? "Ownership lapsed after repeated failed checks. Scans are paused until you verify again."
              : "Prove you control this domain before Aegis will scan it."
        }
        actions={verified && canScan ? <ScanNowButton slug={ws} domainId={domain.id} running={running} /> : null}
      />

      {!verified ? (
        <Panel title={domain.status === "LAPSED" ? "Verify ownership again" : "Verify ownership"} className="mb-6">
          {domain.lastVerifyError ? (
            <p role="status" className="mb-4 rounded-lg border border-sev-medium/30 bg-sev-medium/10 px-3 py-2 text-sm text-sev-medium">
              Last check: {domain.lastVerifyError}
            </p>
          ) : null}
          <VerificationSteps
            slug={ws}
            domainId={domain.id}
            hostname={domain.hostname}
            method={domain.verificationMethod}
            recordName={txtRecordName(domain.hostname)}
            value={verificationValue(domain.verificationToken)}
            fileUrl={`https://${domain.hostname}${FILE_PATH}`}
            canManage={canManage}
          />
        </Panel>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[1fr_20rem]">
        <Panel title="Scan history" description="Every scan of this domain, newest first. New and fixed counts compare each scan with the one before it.">
          {domain.scans.length === 0 ? (
            <EmptyState title="No scans yet">{verified ? "Run the first scan to get a baseline." : "Scans start once ownership is verified."}</EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Started</TableHead>
                  <TableHead>Result</TableHead>
                  <TableHead className="text-right">New</TableHead>
                  <TableHead className="text-right">Fixed</TableHead>
                  <TableHead className="hidden sm:table-cell">Trigger</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {domain.scans.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      <Link href={`/w/${ws}/scans/${s.id}`} className="underline-offset-4 hover:underline">
                        {fmtDateTime(s.startedAt)}
                      </Link>
                    </TableCell>
                    <TableCell>
                      {s.status === "COMPLETED" ? (
                        <span className="tabular font-semibold">
                          {s.grade} <span className="font-normal text-muted-foreground">{s.score}/100</span>
                        </span>
                      ) : s.status === "RUNNING" ? (
                        <span className="text-sev-low">Running</span>
                      ) : (
                        <span className="text-sev-critical">Failed</span>
                      )}
                    </TableCell>
                    <TableCell className="tabular text-right">{s.status === "COMPLETED" && s.previousScanId ? s.newCount : "-"}</TableCell>
                    <TableCell className="tabular text-right">{s.status === "COMPLETED" && s.previousScanId ? s.fixedCount : "-"}</TableCell>
                    <TableCell className="hidden text-muted-foreground sm:table-cell">{s.trigger === "SCHEDULED" ? "Scheduled" : "Manual"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>

        <div className="grid content-start gap-6">
          <Panel title="Current posture">
            <div className="flex items-center gap-4">
              <Shield grade={latest?.grade} score={latest?.score} size={64} />
              <div className="text-sm">
                {latest ? (
                  <>
                    <p className="tabular text-2xl font-extrabold">{latest.score}/100</p>
                    <p className="text-muted-foreground">Scanned {ago(latest.finishedAt!)}</p>
                    {latest.certDaysLeft !== null ? <p className="text-muted-foreground">Certificate: {latest.certDaysLeft} days left</p> : null}
                  </>
                ) : (
                  <p className="text-muted-foreground">No completed scan yet.</p>
                )}
              </div>
            </div>
          </Panel>
          <Panel title="Schedule">
            <ScheduleSelect slug={ws} domainId={domain.id} current={domain.scanIntervalHours} disabled={!canManage} />
            <p className="mt-2 text-sm text-muted-foreground">
              {domain.scanIntervalHours && domain.nextScanAt
                ? verified
                  ? `Next scan ${until(domain.nextScanAt)}.`
                  : "Paused until ownership is verified."
                : "Scans run only when someone starts one."}
            </p>
            {domain.verifyFailures > 0 && verified ? (
              <p className="mt-2 text-sm text-sev-medium">
                The last {domain.verifyFailures} ownership re-check{domain.verifyFailures === 1 ? "" : "s"} failed. Ownership lapses after {LAPSE_AFTER}.
              </p>
            ) : null}
          </Panel>
          {canManage ? (
            <Panel title="Remove">
              <p className="mb-3 text-sm text-muted-foreground">Deletes the domain, its scans, findings and alerts.</p>
              <DeleteDomainButton slug={ws} domainId={domain.id} hostname={domain.hostname} />
            </Panel>
          ) : null}
        </div>
      </div>
    </>
  );
}
