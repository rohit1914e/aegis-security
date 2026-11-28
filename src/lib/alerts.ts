import type { AlertKind, Severity } from "@/generated/prisma/enums";
import type { Prisma } from "@/generated/prisma/client";
import { db } from "@/lib/db";
import { appUrl, sendEmail } from "@/lib/email";

export type AlertDraft = {
  workspaceId: string;
  domainId: string | null;
  kind: AlertKind;
  severity: Severity;
  title: string;
  body: string;
  /** Path inside the workspace, e.g. /scans/abc. */
  link: string | null;
  dedupKey: string;
};

type Tx = Prisma.TransactionClient;

/**
 * Inserts alerts, silently skipping any whose dedupKey already exists in the
 * workspace (so a certificate at 6 days left alerts once, not on every scan).
 * Returns only the rows actually created, which are the ones to email.
 */
export async function insertAlerts(tx: Tx, drafts: AlertDraft[]) {
  if (drafts.length === 0) return [];
  return tx.alert.createManyAndReturn({ data: drafts, skipDuplicates: true });
}

export const KIND_LABEL: Record<AlertKind, string> = {
  CERT_EXPIRING: "Certificate expiring",
  NEW_ISSUE: "New issue",
  HEADER_REMOVED: "Header removed",
  SCORE_DROP: "Score dropped",
  NEW_VULNERABILITY: "New vulnerability",
  VERIFICATION_LAPSED: "Ownership lapsed",
  SCAN_FAILED: "Scan failed",
};

/** Emails each new alert to the workspace members who have alert emails on. Runs after the transaction commits. */
export async function emailAlerts(alerts: { workspaceId: string; title: string; body: string; link: string | null; kind: AlertKind }[]) {
  if (alerts.length === 0) return;
  const byWorkspace = new Map<string, typeof alerts>();
  for (const a of alerts) byWorkspace.set(a.workspaceId, [...(byWorkspace.get(a.workspaceId) ?? []), a]);
  for (const [workspaceId, list] of byWorkspace) {
    const ws = await db.workspace.findUnique({
      where: { id: workspaceId },
      select: { slug: true, name: true, memberships: { where: { emailAlerts: true }, select: { user: { select: { email: true } } } } },
    });
    if (!ws) continue;
    for (const a of list) {
      const link = `${appUrl()}/w/${ws.slug}${a.link ?? "/alerts"}`;
      for (const m of ws.memberships) {
        await sendEmail({
          workspaceId,
          to: m.user.email,
          subject: `[Aegis] ${a.title}`,
          body: `${KIND_LABEL[a.kind]} in ${ws.name}\n\n${a.title}\n\n${a.body}\n\nDetails: ${link}\n\nYou get these because alert emails are on for you in ${ws.name}. Turn them off under Settings.`,
        });
      }
    }
  }
}
