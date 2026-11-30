import type { Metadata } from "next";
import Link from "next/link";
import { EmptyState, PageHeader, Panel } from "@/components/app/ui";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { ago, plural } from "@/lib/format";
import { can } from "@/lib/permissions";
import { UploadForm } from "./upload-form";

export const metadata: Metadata = { title: "Dependencies" };

export default async function DependenciesPage({ params }: PageProps<"/w/[ws]/dependencies">) {
  const { ws } = await params;
  const { workspace, role } = await requireWorkspace(ws);
  const scans = await db.dependencyScan.findMany({ where: { workspaceId: workspace.id }, orderBy: { createdAt: "desc" }, take: 50 });
  const projects = [...new Set(scans.map((s) => s.project))];
  return (
    <>
      <PageHeader title="Dependencies" description="Upload a lockfile and every pinned package is checked against the public OSV vulnerability database. Only package names and versions are looked up; your file is not stored." />
      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <section aria-label="Uploads">
          {scans.length === 0 ? (
            <EmptyState title="No lockfiles checked yet">{can(role, "deps.upload") ? "Upload one with the form." : "An owner or editor can upload lockfiles."}</EmptyState>
          ) : (
            <ul className="grid gap-3">
              {scans.map((s) => (
                <li key={s.id}>
                  <Link href={`/w/${ws}/dependencies/${s.id}`} className="flex items-center gap-4 rounded-xl border border-border bg-card p-4 hover:border-bronze/40">
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-semibold">{s.project}</p>
                      <p className="text-sm text-muted-foreground">
                        {s.filename}, {plural(s.packageCount, "package")}, {ago(s.createdAt)}
                      </p>
                    </div>
                    <div className="text-right text-sm">
                      <p className={`tabular font-semibold ${s.vulnCount ? "text-sev-high" : "text-ok"}`}>{s.vulnCount ? plural(s.vulnCount, "vulnerability", "vulnerabilities") : "Clean"}</p>
                      {s.newCount || s.fixedCount ? <p className="text-xs text-muted-foreground">{s.newCount} new, {s.fixedCount} fixed</p> : null}
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
        {can(role, "deps.upload") ? (
          <Panel title="Check a lockfile">
            <UploadForm slug={ws} projects={projects} />
          </Panel>
        ) : null}
      </div>
    </>
  );
}
