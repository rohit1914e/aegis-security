import { redirect } from "next/navigation";
import { db } from "@/lib/db";
import { requireUser } from "@/lib/auth";

export default async function WorkspaceIndex() {
  const user = await requireUser("/w");
  const m = await db.membership.findFirst({ where: { userId: user.id }, orderBy: { createdAt: "asc" }, select: { workspace: { select: { slug: true } } } });
  redirect(m ? `/w/${m.workspace.slug}` : "/onboarding");
}
