"use server";

import { redirect } from "next/navigation";
import { requireUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { hashToken } from "@/lib/tokens";

export async function acceptInviteAction(token: string): Promise<{ ok: false; message: string } | void> {
  const user = await requireUser(`/invite/${token}`);
  const slug = await db.$transaction(async (tx) => {
    const inv = await tx.invitation.findUnique({ where: { tokenHash: hashToken(token) }, include: { workspace: { select: { slug: true } } } });
    if (!inv || inv.acceptedAt || inv.expiresAt < new Date()) return null;
    if (inv.email.toLowerCase() !== user.email.toLowerCase()) return "mismatch" as const;
    await tx.membership.upsert({ where: { userId_workspaceId: { userId: user.id, workspaceId: inv.workspaceId } }, update: {}, create: { workspaceId: inv.workspaceId, userId: user.id, role: inv.role } });
    await tx.invitation.update({ where: { id: inv.id }, data: { acceptedAt: new Date() } });
    return inv.workspace.slug;
  });
  if (slug === null) return { ok: false, message: "This invitation has expired, was revoked, or was already used." };
  if (slug === "mismatch") return { ok: false, message: "This invitation was sent to a different email address. Sign in with that account." };
  redirect(`/w/${slug}`);
}
