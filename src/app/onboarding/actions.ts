"use server";

import { redirect } from "next/navigation";
import { db } from "@/lib/db";
import { pgErrorCode } from "@/lib/db";
import { requireUser } from "@/lib/auth";
import { fieldErrors, workspaceSchema } from "@/lib/validation";
import type { FormState } from "@/components/form";

export async function createWorkspaceAction(_prev: FormState | undefined, formData: FormData): Promise<FormState> {
  const user = await requireUser("/onboarding");
  const raw = Object.fromEntries(formData) as Record<string, string>;
  const parsed = workspaceSchema.safeParse(raw);
  if (!parsed.success) return { errors: fieldErrors(parsed.error), values: raw };
  if ((await db.membership.count({ where: { userId: user.id } })) >= 10) {
    return { message: "You can belong to at most 10 workspaces.", values: raw };
  }
  try {
    await db.workspace.create({ data: { ...parsed.data, memberships: { create: { userId: user.id, role: "OWNER" } } } });
  } catch (e) {
    if (pgErrorCode(e) === "23505" || pgErrorCode(e) === "P2002") return { errors: { slug: "That address is taken. Try another." }, values: raw };
    throw e;
  }
  redirect(`/w/${parsed.data.slug}`);
}
