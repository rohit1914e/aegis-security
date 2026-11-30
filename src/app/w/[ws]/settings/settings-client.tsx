"use client";

import { useActionState, useState } from "react";
import { ActionButton } from "@/components/app/action-button";
import { Field, FormMessage, SubmitButton } from "@/components/form";
import { Input } from "@/components/ui/input";
import { deleteWorkspaceAction, renameWorkspaceAction, setEmailAlertsAction } from "../actions";

export function RenameForm({ slug, name }: { slug: string; name: string }) {
  const [state, action] = useActionState(renameWorkspaceAction.bind(null, slug), undefined);
  return (
    <form action={action} className="grid max-w-md gap-4" noValidate>
      <FormMessage state={state} />
      <Field label="Workspace name" name="name" error={state?.errors?.name}>
        <Input name="name" required defaultValue={state?.values?.name ?? name} className="h-10" />
      </Field>
      <SubmitButton pendingLabel="Saving" className="justify-self-start">Save name</SubmitButton>
    </form>
  );
}

export function EmailToggle({ slug, on }: { slug: string; on: boolean }) {
  return (
    <ActionButton variant="outline" action={() => setEmailAlertsAction(slug, !on)}>
      {on ? "Turn off alert emails" : "Turn on alert emails"}
    </ActionButton>
  );
}

export function DeleteWorkspace({ slug }: { slug: string }) {
  const [text, setText] = useState("");
  return (
    <div className="grid max-w-md gap-3">
      <label className="grid gap-1.5 text-sm">
        <span>
          Type <code className="font-mono font-semibold">{slug}</code> to confirm
        </span>
        <Input value={text} onChange={(e) => setText(e.target.value)} className="h-10" autoComplete="off" />
      </label>
      <ActionButton variant="destructive" disabled={text.trim() !== slug} action={() => deleteWorkspaceAction(slug, text)} className="justify-self-start">
        Delete workspace and all its data
      </ActionButton>
    </div>
  );
}
