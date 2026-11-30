"use server";

import { after } from "next/server";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import type { FormState } from "@/components/form";
import type { Role, VerificationMethod } from "@/generated/prisma/enums";
import { PermissionError, requirePermission, requireWorkspace } from "@/lib/auth";
import { db, pgErrorCode } from "@/lib/db";
import { OsvError } from "@/lib/deps/osv";
import { MAX_UPLOAD_BYTES, ParseError } from "@/lib/deps/parse";
import { runDependencyScan } from "@/lib/deps/service";
import { appUrl, emailEnabled, sendEmail } from "@/lib/email";
import { normalizeHostname } from "@/lib/net/hostname";
import { isTestHost } from "@/lib/net/test-targets";
import { ROLE_LABEL } from "@/lib/permissions";
import { rateLimit } from "@/lib/rate-limit";
import { executeScan, ScanRefused, startScan } from "@/lib/scan/run";
import { hashToken, newToken } from "@/lib/tokens";
import { fieldErrors, inviteSchema, projectSchema, scheduleSchema, workspaceSchema } from "@/lib/validation";
import { newVerificationToken, verifyDomain } from "@/lib/verify";

export type ActionResult = { ok: boolean; message: string };

const MAX_DOMAINS = 50;

function denied(e: unknown): ActionResult | null {
  if (e instanceof PermissionError) return { ok: false, message: e.message };
  return null;
}

/* Domains ---------------------------------------------------------------- */

export async function addDomainAction(slug: string, _prev: FormState | undefined, formData: FormData): Promise<FormState> {
  const raw = { hostname: String(formData.get("hostname") ?? ""), method: String(formData.get("method") ?? "DNS_TXT") };
  let ctx;
  try {
    ctx = await requirePermission(slug, "domains.manage");
  } catch (e) {
    return { message: denied(e)?.message ?? "Something went wrong.", values: raw };
  }
  const host = normalizeHostname(raw.hostname, isTestHost);
  if (!host.ok) return { errors: { hostname: host.error }, values: raw };
  const method: VerificationMethod = raw.method === "HTTP_FILE" ? "HTTP_FILE" : "DNS_TXT";
  if ((await db.domain.count({ where: { workspaceId: ctx.workspace.id } })) >= MAX_DOMAINS) {
    return { message: `A workspace can monitor up to ${MAX_DOMAINS} domains.`, values: raw };
  }
  let id: string;
  try {
    id = (await db.domain.create({ data: { workspaceId: ctx.workspace.id, hostname: host.hostname, verificationMethod: method, verificationToken: newVerificationToken() } })).id;
  } catch (e) {
    if (pgErrorCode(e) === "23505" || pgErrorCode(e) === "P2002") return { errors: { hostname: `${host.hostname} is already in this workspace.` }, values: raw };
    throw e;
  }
  redirect(`/w/${slug}/domains/${id}`);
}

async function ownedDomain(workspaceId: string, domainId: string) {
  return db.domain.findFirst({ where: { id: domainId, workspaceId } });
}

export async function setVerificationMethodAction(slug: string, domainId: string, method: VerificationMethod): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "domains.manage");
    const d = await ownedDomain(ctx.workspace.id, domainId);
    if (!d) return { ok: false, message: "Domain not found." };
    await db.domain.update({ where: { id: d.id }, data: { verificationMethod: method === "HTTP_FILE" ? "HTTP_FILE" : "DNS_TXT", lastVerifyError: null } });
    revalidatePath(`/w/${slug}/domains/${domainId}`);
    return { ok: true, message: method === "HTTP_FILE" ? "Switched to the file method." : "Switched to the DNS record method." };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

export async function verifyDomainAction(slug: string, domainId: string): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "domains.manage");
    const d = await ownedDomain(ctx.workspace.id, domainId);
    if (!d) return { ok: false, message: "Domain not found." };
    if (!(await rateLimit(`verify:${d.id}`, 20, 3600))) return { ok: false, message: "Too many verification attempts for this domain. Try again in an hour." };
    const r = await verifyDomain(ctx.workspace.id, d.id);
    revalidatePath(`/w/${slug}/domains/${domainId}`);
    return r.ok ? { ok: true, message: `Verified. You can now scan ${d.hostname}.` } : { ok: false, message: r.reason };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

export async function scanNowAction(slug: string, domainId: string): Promise<ActionResult> {
  let scanId: string;
  try {
    const ctx = await requirePermission(slug, "scans.run");
    const d = await ownedDomain(ctx.workspace.id, domainId);
    if (!d) return { ok: false, message: "Domain not found." };
    if (!(await rateLimit(`scan:ws:${ctx.workspace.id}`, 30, 3600)) || !(await rateLimit(`scan:domain:${d.id}`, 4, 600))) {
      return { ok: false, message: "That's a lot of scans in a short time. Wait a few minutes before scanning again." };
    }
    scanId = await startScan({ workspaceId: ctx.workspace.id, domainId: d.id, trigger: "MANUAL", requestedBy: ctx.user.id });
  } catch (e) {
    if (e instanceof ScanRefused) return { ok: false, message: e.message };
    const d = denied(e);
    if (d) return d;
    throw e;
  }
  // Runs after the response is sent; the scan page polls until it finishes.
  after(() => executeScan(scanId).catch((err) => console.error("[scan] failed", scanId, err)));
  redirect(`/w/${slug}/scans/${scanId}`);
}

export async function setScheduleAction(slug: string, domainId: string, interval: string): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "domains.manage");
    const parsed = scheduleSchema.safeParse({ interval });
    if (!parsed.success) return { ok: false, message: "Choose one of the listed intervals." };
    const d = await ownedDomain(ctx.workspace.id, domainId);
    if (!d) return { ok: false, message: "Domain not found." };
    const hours = parsed.data.interval === "manual" ? null : Number(parsed.data.interval);
    await db.domain.update({ where: { id: d.id }, data: { scanIntervalHours: hours, nextScanAt: hours ? new Date() : null } });
    revalidatePath(`/w/${slug}/domains/${domainId}`);
    return { ok: true, message: hours ? "Schedule saved. The first scheduled scan runs on the next scheduler pass." : "Scheduled scans turned off." };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

export async function deleteDomainAction(slug: string, domainId: string): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "domains.manage");
    const res = await db.domain.deleteMany({ where: { id: domainId, workspaceId: ctx.workspace.id } });
    if (res.count === 0) return { ok: false, message: "Domain not found." };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
  redirect(`/w/${slug}/domains`);
}

/* Alerts ----------------------------------------------------------------- */

export async function markAlertReadAction(slug: string, alertId: string, read: boolean): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "alerts.update");
    const res = await db.alert.updateMany({ where: { id: alertId, workspaceId: ctx.workspace.id }, data: { readAt: read ? new Date() : null } });
    if (res.count === 0) return { ok: false, message: "Alert not found." };
    revalidatePath(`/w/${slug}`, "layout");
    return { ok: true, message: read ? "Marked as read." : "Marked as unread." };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

export async function markAllReadAction(slug: string): Promise<ActionResult> {
  const ctx = await requirePermission(slug, "alerts.update");
  const res = await db.alert.updateMany({ where: { workspaceId: ctx.workspace.id, readAt: null }, data: { readAt: new Date() } });
  revalidatePath(`/w/${slug}`, "layout");
  return { ok: true, message: res.count ? `Marked ${res.count} alert${res.count === 1 ? "" : "s"} as read.` : "Nothing unread." };
}

/* Dependencies ------------------------------------------------------------ */

export async function uploadDependenciesAction(slug: string, _prev: FormState | undefined, formData: FormData): Promise<FormState> {
  const values = { project: String(formData.get("project") ?? "") };
  let ctx;
  try {
    ctx = await requirePermission(slug, "deps.upload");
  } catch (e) {
    return { message: denied(e)?.message ?? "Something went wrong.", values };
  }
  const project = projectSchema.safeParse(values);
  if (!project.success) return { errors: fieldErrors(project.error), values };
  const file = formData.get("file");
  if (!(file instanceof File) || file.size === 0) return { errors: { file: "Choose a lockfile to upload." }, values };
  if (file.size > MAX_UPLOAD_BYTES) return { errors: { file: "That file is larger than 2 MB." }, values };
  if (!(await rateLimit(`deps:${ctx.workspace.id}`, 20, 3600))) return { message: "Too many uploads in the last hour. Try again later.", values };
  let id: string;
  try {
    id = await runDependencyScan({ workspaceId: ctx.workspace.id, project: project.data.project, filename: file.name, content: await file.text(), uploadedBy: ctx.user.id });
  } catch (e) {
    if (e instanceof ParseError) return { errors: { file: e.message }, values };
    if (e instanceof OsvError) return { message: `${e.message}. Nothing was saved; try again shortly.`, values };
    throw e;
  }
  redirect(`/w/${slug}/dependencies/${id}`);
}

export async function deleteDependencyScanAction(slug: string, id: string): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "deps.upload");
    const res = await db.dependencyScan.deleteMany({ where: { id, workspaceId: ctx.workspace.id } });
    if (res.count === 0) return { ok: false, message: "Upload not found." };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
  redirect(`/w/${slug}/dependencies`);
}

/* Members ---------------------------------------------------------------- */

export async function inviteAction(slug: string, _prev: FormState | undefined, formData: FormData): Promise<FormState & { link?: string }> {
  const raw = { email: String(formData.get("email") ?? ""), role: String(formData.get("role") ?? "VIEWER") };
  let ctx;
  try {
    ctx = await requirePermission(slug, "members.manage");
  } catch (e) {
    return { message: denied(e)?.message ?? "Something went wrong.", values: raw };
  }
  const parsed = inviteSchema.safeParse(raw);
  if (!parsed.success) return { errors: fieldErrors(parsed.error), values: raw };
  if (!(await rateLimit(`invite:${ctx.workspace.id}`, 30, 3600))) return { message: "Too many invitations in the last hour.", values: raw };
  const already = await db.membership.findFirst({ where: { workspaceId: ctx.workspace.id, user: { email: parsed.data.email } } });
  if (already) return { errors: { email: "That person is already a member." }, values: raw };
  const token = newToken();
  await db.invitation.create({
    data: { workspaceId: ctx.workspace.id, email: parsed.data.email, role: parsed.data.role, tokenHash: hashToken(token), invitedBy: ctx.user.name, expiresAt: new Date(Date.now() + 7 * 86_400_000) },
  });
  const link = `${appUrl()}/invite/${token}`;
  await sendEmail({
    workspaceId: ctx.workspace.id,
    to: parsed.data.email,
    subject: `${ctx.user.name} invited you to ${ctx.workspace.name} on Aegis`,
    body: `${ctx.user.name} invited you to join ${ctx.workspace.name} as ${ROLE_LABEL[parsed.data.role as Role]}.\n\nAccept: ${link}\n\nThe link works for 7 days.`,
    redact: [token],
  });
  revalidatePath(`/w/${slug}/members`);
  return {
    ok: true,
    message: emailEnabled() ? `Invitation emailed to ${parsed.data.email}. You can also share the link below.` : `Invitation created. Email isn't configured, so share this link with ${parsed.data.email}:`,
    link,
  };
}

export async function revokeInviteAction(slug: string, id: string): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "members.manage");
    const res = await db.invitation.deleteMany({ where: { id, workspaceId: ctx.workspace.id, acceptedAt: null } });
    revalidatePath(`/w/${slug}/members`);
    return res.count ? { ok: true, message: "Invitation revoked." } : { ok: false, message: "Invitation not found." };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

/** Changes a member's role, refusing to leave the workspace without an owner (checked under a row lock). */
export async function changeRoleAction(slug: string, membershipId: string, role: Role): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "members.manage");
    if (!["OWNER", "EDITOR", "VIEWER"].includes(role)) return { ok: false, message: "Unknown role." };
    const result = await db.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "Membership" WHERE "workspaceId" = ${ctx.workspace.id} FOR UPDATE`;
      const m = await tx.membership.findFirst({ where: { id: membershipId, workspaceId: ctx.workspace.id } });
      if (!m) return { ok: false, message: "Member not found." };
      if (m.role === "OWNER" && role !== "OWNER" && (await tx.membership.count({ where: { workspaceId: ctx.workspace.id, role: "OWNER" } })) <= 1) {
        return { ok: false, message: "A workspace needs at least one owner. Make someone else an owner first." };
      }
      await tx.membership.update({ where: { id: m.id }, data: { role } });
      return { ok: true, message: `Role changed to ${ROLE_LABEL[role]}.` };
    });
    revalidatePath(`/w/${slug}/members`);
    return result;
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

export async function removeMemberAction(slug: string, membershipId: string): Promise<ActionResult> {
  try {
    const ctx = await requireWorkspace(slug);
    const result = await db.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM "Membership" WHERE "workspaceId" = ${ctx.workspace.id} FOR UPDATE`;
      const m = await tx.membership.findFirst({ where: { id: membershipId, workspaceId: ctx.workspace.id } });
      if (!m) return { ok: false, message: "Member not found." };
      const self = m.userId === ctx.user.id;
      // Anyone may leave; only owners may remove others.
      if (!self && ctx.role !== "OWNER") return { ok: false, message: "Your role doesn't allow this. Ask a workspace owner." };
      if (m.role === "OWNER" && (await tx.membership.count({ where: { workspaceId: ctx.workspace.id, role: "OWNER" } })) <= 1) {
        return { ok: false, message: "The last owner can't leave. Make someone else an owner, or delete the workspace." };
      }
      await tx.membership.delete({ where: { id: m.id } });
      return { ok: true, message: self ? "You left the workspace." : "Member removed.", self };
    });
    if (result.ok && "self" in result && result.self) redirect("/w");
    revalidatePath(`/w/${slug}/members`);
    return { ok: result.ok, message: result.message };
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
}

/* Settings --------------------------------------------------------------- */

export async function renameWorkspaceAction(slug: string, _prev: FormState | undefined, formData: FormData): Promise<FormState> {
  const raw = { name: String(formData.get("name") ?? ""), slug };
  try {
    const ctx = await requirePermission(slug, "workspace.manage");
    const parsed = workspaceSchema.pick({ name: true }).safeParse(raw);
    if (!parsed.success) return { errors: fieldErrors(parsed.error), values: raw };
    await db.workspace.update({ where: { id: ctx.workspace.id }, data: { name: parsed.data.name } });
    revalidatePath(`/w/${slug}`, "layout");
    return { ok: true, message: "Workspace renamed.", values: raw };
  } catch (e) {
    return { message: denied(e)?.message ?? "Something went wrong.", values: raw };
  }
}

export async function setEmailAlertsAction(slug: string, on: boolean): Promise<ActionResult> {
  const ctx = await requireWorkspace(slug);
  await db.membership.update({ where: { id: ctx.membership.id }, data: { emailAlerts: on } });
  revalidatePath(`/w/${slug}/settings`);
  return { ok: true, message: on ? "Alert emails turned on." : "Alert emails turned off." };
}

export async function deleteWorkspaceAction(slug: string, confirm: string): Promise<ActionResult> {
  try {
    const ctx = await requirePermission(slug, "workspace.manage");
    if (confirm.trim() !== ctx.workspace.slug) return { ok: false, message: `Type ${ctx.workspace.slug} to confirm.` };
    await db.workspace.delete({ where: { id: ctx.workspace.id } });
  } catch (e) {
    const d = denied(e);
    if (d) return d;
    throw e;
  }
  redirect("/w");
}
