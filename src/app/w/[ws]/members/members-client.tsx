"use client";

import { useActionState } from "react";
import { ActionButton } from "@/components/app/action-button";
import { CopyButton } from "@/components/app/copy-button";
import { Field, FormMessage, SubmitButton } from "@/components/form";
import { Input } from "@/components/ui/input";
import { ROLES, ROLE_DESCRIPTION, ROLE_LABEL } from "@/lib/permissions";
import { changeRoleAction, inviteAction, removeMemberAction, revokeInviteAction } from "../actions";

const selectClass = "h-10 rounded-lg border border-input bg-input/30 px-3 text-sm";

export function InviteForm({ slug }: { slug: string }) {
  const [state, action] = useActionState(inviteAction.bind(null, slug), undefined);
  return (
    <form action={action} className="grid gap-4" noValidate>
      <FormMessage state={state} />
      {state?.link ? (
        <div className="flex items-center gap-2 rounded-lg border border-border bg-background/60 p-2">
          <code className="min-w-0 flex-1 truncate text-xs">{state.link}</code>
          <CopyButton value={state.link} />
        </div>
      ) : null}
      <Field label="Email" name="email" error={state?.errors?.email}>
        <Input name="email" type="email" required className="h-10" autoComplete="off" />
      </Field>
      <Field label="Role" name="role" error={state?.errors?.role} hint={ROLES.map((r) => `${ROLE_LABEL[r]}: ${ROLE_DESCRIPTION[r]}`).join(" ")}>
        <select name="role" defaultValue="VIEWER" className={selectClass}>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </select>
      </Field>
      <SubmitButton pendingLabel="Inviting">Send invitation</SubmitButton>
    </form>
  );
}

export function MemberControls({ slug, membershipId, role, isSelf }: { slug: string; membershipId: string; role: string; isSelf: boolean }) {
  return (
    <div className="flex items-center gap-2">
      <select
        aria-label="Role"
        className={selectClass}
        defaultValue={role}
        onChange={async (e) => {
          const { toast } = await import("sonner");
          const res = await changeRoleAction(slug, membershipId, e.target.value as "OWNER" | "EDITOR" | "VIEWER");
          (res?.ok ? toast.success : toast.error)(res?.message ?? "Done");
        }}
      >
        {ROLES.map((r) => (
          <option key={r} value={r}>
            {ROLE_LABEL[r]}
          </option>
        ))}
      </select>
      <ActionButton variant="ghost" size="sm" confirm={isSelf ? "Leave this workspace?" : "Remove this member?"} action={() => removeMemberAction(slug, membershipId)}>
        {isSelf ? "Leave" : "Remove"}
      </ActionButton>
    </div>
  );
}

export function RevokeInvite({ slug, id }: { slug: string; id: string }) {
  return (
    <ActionButton variant="ghost" size="sm" action={() => revokeInviteAction(slug, id)}>
      Revoke
    </ActionButton>
  );
}
