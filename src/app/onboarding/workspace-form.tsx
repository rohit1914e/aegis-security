"use client";

import { useActionState, useState } from "react";
import { Input } from "@/components/ui/input";
import { Field, FormMessage, SubmitButton } from "@/components/form";
import { createWorkspaceAction } from "./actions";

const slugify = (s: string) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);

export function WorkspaceForm() {
  const [state, action] = useActionState(createWorkspaceAction, undefined);
  const [name, setName] = useState(state?.values?.name ?? "");
  const [slug, setSlug] = useState(state?.values?.slug ?? "");
  const [touched, setTouched] = useState(false);
  return (
    <form action={action} className="mt-8 grid gap-5" noValidate>
      <FormMessage state={state} />
      <Field label="Workspace name" name="name" error={state?.errors?.name} hint="Your team or company, e.g. Kestrel Outfitters.">
        <Input
          name="name"
          required
          value={name}
          onChange={(e) => {
            setName(e.target.value);
            if (!touched) setSlug(slugify(e.target.value));
          }}
          className="h-10"
        />
      </Field>
      <Field label="Workspace address" name="slug" error={state?.errors?.slug} hint={`Used in links: /w/${slug || "your-team"}`}>
        <Input
          name="slug"
          required
          value={slug}
          onChange={(e) => {
            setTouched(true);
            setSlug(e.target.value);
          }}
          className="h-10 font-mono"
        />
      </Field>
      <SubmitButton pendingLabel="Creating workspace" className="h-10">
        Create workspace
      </SubmitButton>
    </form>
  );
}
