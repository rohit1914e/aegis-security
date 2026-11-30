import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Download } from "lucide-react";
import { AutoRefresh } from "@/components/app/auto-refresh";
import { EmptyState, PageHeader, Panel, SeverityBadge } from "@/components/app/ui";
import { Shield } from "@/components/shield";
import { Button } from "@/components/ui/button";
import type { FindingCategory } from "@/generated/prisma/enums";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { fmtDateTime } from "@/lib/format";
import { severityRank } from "@/lib/scan/score";
import type { Observations } from "@/lib/scan/types";

export const metadata: Metadata = { title: "Scan" };

const CATEGORY_LABEL: Record<FindingCategory, string> = {
  TRANSPORT: "HTTPS and redirects",
  HEADERS: "Security headers",
  COOKIES: "Cookies",
  TLS: "TLS and certificate",
  DNS: "DNS and email",
};
const CATEGORY_ORDER: FindingCategory[] = ["TRANSPORT", "TLS", "HEADERS", "COOKIES", "DNS"];

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-0.5 py-2 sm:grid-cols-[10rem_1fr] sm:gap-4">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm break-words">{children}</dd>
    </div>
  );
}

const mono = "font-mono text-[0.8rem]";

export default async function ScanPage({ params }: PageProps<"/w/[ws]/scans/[id]">) {
  const { ws, id } = await params;
  const { workspace } = await requireWorkspace(ws);
  const scan = await db.scan.findFirst({
    where: { id, workspaceId: workspace.id },
    include: { domain: { select: { id: true, hostname: true } }, findings: true },
  });
  if (!scan) notFound();

  const previous = scan.previousScanId
    ? await db.scan.findFirst({ where: { id: scan.previousScanId, workspaceId: workspace.id }, include: { findings: { select: { key: true, title: true, severity: true } } } })
    : null;
  const prevKeys = new Set(previous?.findings.map((f) => f.key));
  const nowKeys = new Set(scan.findings.map((f) => f.key));
  const fixed = previous ? previous.findings.filter((f) => !nowKeys.has(f.key)) : [];
  const findings = [...scan.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.title.localeCompare(b.title));
  const o = scan.observations as Observations | null;

  return (
    <>
      <AutoRefresh active={scan.status === "RUNNING"} />
      <p className="mb-2 text-sm">
        <Link href={`/w/${ws}/domains/${scan.domain.id}`} className="font-mono text-muted-foreground hover:text-foreground">
          {scan.domain.hostname}
        </Link>
      </p>
      <PageHeader
        title={scan.status === "RUNNING" ? "Scan in progress" : scan.status === "FAILED" ? "Scan failed" : `Scan of ${scan.domain.hostname}`}
        description={`${scan.trigger === "SCHEDULED" ? "Scheduled" : "Manual"} scan started ${fmtDateTime(scan.startedAt)}${scan.finishedAt ? `, finished ${fmtDateTime(scan.finishedAt)}` : ""}.`}
        actions={
          scan.status === "COMPLETED" ? (
            <Button asChild variant="outline">
              <a href={`/api/w/${ws}/scans/${scan.id}/report.pdf`} download>
                <Download aria-hidden="true" /> Download PDF report
              </a>
            </Button>
          ) : null
        }
      />

      {scan.status === "RUNNING" ? (
        <Panel>
          <div role="status" className="flex items-center gap-4">
            <Shield size={56} label="Scan running" />
            <div>
              <p className="font-semibold">Checking HTTPS, headers, TLS and DNS for {scan.domain.hostname}</p>
              <p className="text-sm text-muted-foreground">This usually takes under 30 seconds. The page updates by itself.</p>
            </div>
          </div>
        </Panel>
      ) : scan.status === "FAILED" ? (
        <Panel>
          <p role="alert" className="text-sev-critical">
            {scan.error ?? "The scan didn't finish."}
          </p>
          <p className="mt-2 text-sm text-muted-foreground">Nothing was scored. Fix the cause and scan again from the domain page.</p>
        </Panel>
      ) : (
        <>
          <section aria-label="Score" className="mb-6 flex flex-wrap items-center gap-6 rounded-xl border border-border bg-card p-5">
            <Shield grade={scan.grade} score={scan.score} size={96} />
            <div>
              <p className="tabular text-4xl font-extrabold">
                {scan.score}
                <span className="text-xl text-muted-foreground">/100</span>
              </p>
              <p className="mt-1 text-muted-foreground">
                Grade {scan.grade}. {findings.length} finding{findings.length === 1 ? "" : "s"}, {findings.reduce((s, f) => s + f.deduction, 0)} points deducted.{" "}
                <Link href="/methodology" className="text-bronze underline-offset-4 hover:underline">
                  How scores work
                </Link>
              </p>
              {previous ? (
                <p className="mt-1 text-sm">
                  Compared with the{" "}
                  <Link href={`/w/${ws}/scans/${previous.id}`} className="underline underline-offset-4">
                    previous scan
                  </Link>{" "}
                  ({previous.grade}, {previous.score}): <span className="text-sev-high">{scan.newCount} new</span>, <span className="text-ok">{scan.fixedCount} fixed</span>.
                </p>
              ) : (
                <p className="mt-1 text-sm text-muted-foreground">This is the first completed scan, so it&apos;s the baseline for future comparisons.</p>
              )}
            </div>
          </section>

          {fixed.length ? (
            <Panel title="Fixed since the previous scan" className="mb-6">
              <ul className="grid gap-2">
                {fixed.map((f) => (
                  <li key={f.key} className="flex items-center gap-3 text-sm">
                    <span className="inline-flex h-5 items-center rounded border border-ok/40 bg-ok/10 px-1.5 text-xs font-semibold text-ok">Fixed</span>
                    <span className="text-muted-foreground line-through decoration-muted-foreground/50">{f.title}</span>
                  </li>
                ))}
              </ul>
            </Panel>
          ) : null}

          <div className="grid gap-6">
            {findings.length === 0 ? <EmptyState title="No findings">Every check passed on this scan.</EmptyState> : null}
            {CATEGORY_ORDER.map((cat) => {
              const list = findings.filter((f) => f.category === cat);
              if (!list.length) return null;
              return (
                <Panel key={cat} title={CATEGORY_LABEL[cat]}>
                  <ul className="grid gap-3">
                    {list.map((f) => (
                      <li key={f.id}>
                        <details className="group rounded-lg border border-border bg-background/40 open:bg-background/70">
                          <summary className="flex cursor-pointer list-none items-center gap-3 p-3 [&::-webkit-details-marker]:hidden">
                            <SeverityBadge severity={f.severity} />
                            <span className="min-w-0 flex-1 font-medium">{f.title}</span>
                            {previous && !prevKeys.has(f.key) ? (
                              <span className="rounded border border-sev-high/40 px-1.5 text-xs font-semibold text-sev-high">New</span>
                            ) : null}
                            <span className="tabular hidden text-sm text-muted-foreground sm:inline">{f.deduction ? `-${f.deduction}` : "0"} pts</span>
                          </summary>
                          <div className="grid gap-3 border-t border-border p-3 text-sm">
                            <p>{f.detail}</p>
                            {f.evidence ? <pre className={`${mono} overflow-x-auto rounded-md bg-card p-3 whitespace-pre-wrap break-all`}>{f.evidence}</pre> : null}
                            <p>
                              <span className="font-semibold">Fix: </span>
                              {f.recommendation}
                            </p>
                            <p className="text-xs text-muted-foreground">
                              First seen {fmtDateTime(f.firstSeenAt)}. Check id <code className="font-mono">{f.key}</code>.
                            </p>
                          </div>
                        </details>
                      </li>
                    ))}
                  </ul>
                </Panel>
              );
            })}

            {o ? (
              <Panel title="What the scan observed" description="The raw evidence behind the findings. Cookie values are never stored.">
                <dl className="divide-y divide-border">
                  <Row label="Resolved addresses">
                    <span className={mono}>{o.addresses.join(", ")}</span>
                  </Row>
                  <Row label="HTTP to HTTPS">
                    {o.http.ok ? (
                      <ol className={`${mono} grid gap-0.5`}>
                        {o.http.hops.map((h, i) => (
                          <li key={i}>
                            {h.status} {h.url}
                          </li>
                        ))}
                      </ol>
                    ) : (
                      <span className="text-muted-foreground">{o.http.error}</span>
                    )}
                  </Row>
                  {o.tls.ok ? (
                    <>
                      <Row label="TLS">
                        <span className={mono}>
                          {o.tls.protocol}, {o.tls.cipher.standardName || o.tls.cipher.name}
                          {o.tls.ephemeral ? `, ${o.tls.ephemeral.name ?? o.tls.ephemeral.type}` : ""}
                        </span>
                      </Row>
                      <Row label="Legacy TLS 1.0/1.1">{o.tls.legacy === "accepted" ? "Accepted" : o.tls.legacy === "refused" ? "Refused" : "Not determinable"}</Row>
                      <Row label="Certificate">
                        <span className={mono}>
                          {o.tls.leaf.subject}, issued by {o.tls.leaf.issuer}
                          <br />
                          valid {o.tls.leaf.validFrom.slice(0, 10)} to {o.tls.leaf.validTo.slice(0, 10)} ({o.tls.leaf.daysLeft} days left)
                          <br />
                          {o.tls.leaf.keyType.toUpperCase()} {o.tls.leaf.keyBits ?? "?"} bit{o.tls.leaf.curve ? ` (${o.tls.leaf.curve})` : ""}
                          <br />
                          names: {o.tls.leaf.subjectAltNames.join(", ") || "(none)"}
                        </span>
                      </Row>
                      <Row label="Chain">
                        {o.tls.authorized ? <span className="text-ok">Trusted</span> : <span className="text-sev-critical">Not trusted ({o.tls.authorizationError})</span>}
                        <span className={`${mono} block text-muted-foreground`}>{o.tls.chain.map((c) => c.subject).join(" <- ")}</span>
                      </Row>
                    </>
                  ) : (
                    <Row label="TLS">
                      <span className="text-muted-foreground">{o.tls.error}</span>
                    </Row>
                  )}
                  <Row label="CAA">{o.dns.caa.ok ? (o.dns.caa.records.length ? <span className={mono}>{o.dns.caa.records.map((r) => `${r.tag} "${r.value}"`).join(", ")} (at {o.dns.caa.foundAt})</span> : "None") : o.dns.caa.error}</Row>
                  <Row label="SPF">{o.dns.spf.ok ? (o.dns.spf.records.length ? <span className={mono}>{o.dns.spf.records.join(" | ")}</span> : "None") : o.dns.spf.error}</Row>
                  <Row label="DMARC">{o.dns.dmarc.ok ? (o.dns.dmarc.records.length ? <span className={mono}>{o.dns.dmarc.records[0]} (at _dmarc.{o.dns.dmarc.foundAt})</span> : "None") : o.dns.dmarc.error}</Row>
                  <Row label="MX">{o.dns.mx.ok ? (o.dns.mx.records.length ? <span className={mono}>{o.dns.mx.records.map((r) => `${r.priority} ${r.exchange || "."}`).join(", ")}</span> : "None") : o.dns.mx.error}</Row>
                  <Row label="DNSSEC">
                    {{ validated: "Signed and validated", signed: "Signed", unsigned: "Not signed", unknown: "Not determinable" }[o.dns.dnssec.status]}
                    <span className="block text-muted-foreground">{o.dns.dnssec.detail}</span>
                  </Row>
                  {o.https.ok ? (
                    <Row label="Response headers">
                      <div className="overflow-x-auto">
                        <table className={`${mono} w-full`}>
                          <tbody>
                            {Object.entries(o.https.headers)
                              .sort(([a], [b]) => a.localeCompare(b))
                              .map(([k, v]) => (
                                <tr key={k} className="align-top">
                                  <th scope="row" className="pr-3 text-left font-normal whitespace-nowrap text-muted-foreground">
                                    {k}
                                  </th>
                                  <td className="break-all">{v}</td>
                                </tr>
                              ))}
                          </tbody>
                        </table>
                      </div>
                    </Row>
                  ) : null}
                </dl>
              </Panel>
            ) : null}
          </div>
        </>
      )}
    </>
  );
}
