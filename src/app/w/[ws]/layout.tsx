import { AppShell } from "@/components/app/shell";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";

export default async function WorkspaceLayout({ children, params }: LayoutProps<"/w/[ws]">) {
  const { ws } = await params;
  const { workspace, user, role } = await requireWorkspace(ws);
  const [unread, workspaces] = await Promise.all([
    db.alert.count({ where: { workspaceId: workspace.id, readAt: null } }),
    db.workspace.findMany({ where: { memberships: { some: { userId: user.id } } }, select: { slug: true, name: true }, orderBy: { createdAt: "asc" } }),
  ]);
  return (
    <AppShell workspace={{ slug: workspace.slug, name: workspace.name }} workspaces={workspaces} user={{ name: user.name, email: user.email }} role={role} unread={unread}>
      {children}
    </AppShell>
  );
}
