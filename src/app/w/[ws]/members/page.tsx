import type { Metadata } from "next";
import { PageHeader, Panel } from "@/components/app/ui";
import { requireWorkspace } from "@/lib/auth";
import { db } from "@/lib/db";
import { fmtDate } from "@/lib/format";
import { can, ROLE_LABEL } from "@/lib/permissions";
import { InviteForm, MemberControls, RevokeInvite } from "./members-client";

export const metadata: Metadata = { title: "Members" };

export default async function MembersPage({ params }: PageProps<"/w/[ws]/members">) {
  const { ws } = await params;
  const { workspace, role, user } = await requireWorkspace(ws);
  const manage = can(role, "members.manage");
  const [members, invites] = await Promise.all([
    db.membership.findMany({ where: { workspaceId: workspace.id }, orderBy: { createdAt: "asc" }, include: { user: { select: { id: true, name: true, email: true } } } }),
    manage ? db.invitation.findMany({ where: { workspaceId: workspace.id, acceptedAt: null, expiresAt: { gt: new Date() } }, orderBy: { createdAt: "desc" } }) : Promise.resolve([]),
  ]);
  return (
    <>
      <PageHeader title="Members" description="Roles are enforced on the server for every action. Owners manage people, editors manage domains and scans, viewers read." />
      <div className="grid gap-6 lg:grid-cols-[1fr_22rem]">
        <div className="grid gap-6">
          <Panel title="People">
            <ul className="divide-y divide-border">
              {members.map((m) => (
                <li key={m.id} className="flex flex-wrap items-center gap-3 py-3 first:pt-0 last:pb-0">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-medium">{m.user.name}{m.user.id === user.id ? " (you)" : ""}</p>
                    <p className="truncate text-sm text-muted-foreground">{m.user.email}</p>
                  </div>
                  {manage || m.user.id === user.id ? <MemberControls slug={ws} membershipId={m.id} role={m.role} isSelf={m.user.id === user.id} /> : <span className="text-sm text-muted-foreground">{ROLE_LABEL[m.role]}</span>}
                </li>
              ))}
            </ul>
          </Panel>
          {manage && invites.length > 0 ? (
            <Panel title="Pending invitations">
              <ul className="divide-y divide-border">
                {invites.map((i) => (
                  <li key={i.id} className="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-medium">{i.email}</p>
                      <p className="text-sm text-muted-foreground">{ROLE_LABEL[i.role]}, expires {fmtDate(i.expiresAt)}</p>
                    </div>
                    <RevokeInvite slug={ws} id={i.id} />
                  </li>
                ))}
              </ul>
            </Panel>
          ) : null}
        </div>
        {manage ? (
          <Panel title="Invite someone">
            <InviteForm slug={ws} />
          </Panel>
        ) : null}
      </div>
    </>
  );
}
