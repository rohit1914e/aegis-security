import type { Metadata } from "next";
import { PageHeader, Panel } from "@/components/app/ui";
import { requireWorkspace } from "@/lib/auth";
import { can } from "@/lib/permissions";
import { emailEnabled } from "@/lib/email";
import { DeleteWorkspace, EmailToggle, RenameForm } from "./settings-client";

export const metadata: Metadata = { title: "Settings" };

export default async function SettingsPage({ params }: PageProps<"/w/[ws]/settings">) {
  const { ws } = await params;
  const { workspace, role, membership } = await requireWorkspace(ws);
  const owner = can(role, "workspace.manage");
  return (
    <>
      <PageHeader title="Settings" description={`Workspace address: /w/${workspace.slug}`} />
      <div className="grid gap-6">
        <Panel title="Your alert emails" description={emailEnabled() ? "Emails go to your account address when something needs attention." : "Email delivery isn't configured on this server, so alerts appear in the app and are logged only."}>
          <p className="mb-3 text-sm text-muted-foreground">Currently {membership.emailAlerts ? "on" : "off"}.</p>
          <EmailToggle slug={ws} on={membership.emailAlerts} />
        </Panel>
        {owner ? (
          <>
            <Panel title="Workspace name">
              <RenameForm slug={ws} name={workspace.name} />
            </Panel>
            <Panel title="Delete workspace" description="Removes domains, scans, findings, alerts and uploads for everyone. This can't be undone.">
              <DeleteWorkspace slug={ws} />
            </Panel>
          </>
        ) : null}
      </div>
    </>
  );
}
