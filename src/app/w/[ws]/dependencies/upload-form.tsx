"use client";

import { useActionState } from "react";
import { Input } from "@/components/ui/input";
import { Field, FormMessage, SubmitButton } from "@/components/form";
import { uploadDependenciesAction } from "../actions";

export function UploadForm({ slug, projects }: { slug: string; projects: string[] }) {
  const [state, action] = useActionState(uploadDependenciesAction.bind(null, slug), undefined);
  return (
    <form action={action} className="grid gap-4" noValidate>
      <FormMessage state={state} />
      <Field label="Project name" name="project" error={state?.errors?.project} hint="Uploads with the same name are compared, so you can see what's new and what you fixed.">
        <Input name="project" required list="projects" defaultValue={state?.values?.project} className="h-10" autoComplete="off" />
      </Field>
      <datalist id="projects">
        {projects.map((p) => (
          <option key={p} value={p} />
        ))}
      </datalist>
      <Field label="Lockfile" name="file" error={state?.errors?.file} hint="package-lock.json, requirements.txt, Pipfile.lock, poetry.lock, Cargo.lock or composer.lock. Up to 2 MB.">
        <Input type="file" name="file" required className="h-10" />
      </Field>
      <SubmitButton pendingLabel="Checking against OSV">Check dependencies</SubmitButton>
    </form>
  );
}
