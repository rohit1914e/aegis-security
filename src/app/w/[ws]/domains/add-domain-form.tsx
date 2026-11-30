"use client";

import { useActionState } from "react";
import { Input } from "@/components/ui/input";
import { Field, FormMessage, SubmitButton } from "@/components/form";
import { addDomainAction } from "../actions";

export function AddDomainForm({ slug }: { slug: string }) {
  const [state, action] = useActionState(addDomainAction.bind(null, slug), undefined);
  return (
    <form action={action} className="grid gap-4" noValidate>
      <FormMessage state={state} />
      <Field label="Domain" name="hostname" error={state?.errors?.hostname} hint="A hostname you control, e.g. shop.example.com. No IP addresses.">
        <Input name="hostname" required placeholder="shop.example.com" defaultValue={state?.values?.hostname} className="h-10 font-mono" autoComplete="off" spellCheck={false} />
      </Field>
      <fieldset className="grid gap-2">
        <legend className="mb-1 text-sm font-medium">How you&apos;ll prove you own it</legend>
        <label className="flex items-start gap-3 rounded-lg border border-border p-3 text-sm has-checked:border-bronze/60 has-checked:bg-bronze/5">
          <input type="radio" name="method" value="DNS_TXT" defaultChecked={state?.values?.method !== "HTTP_FILE"} className="mt-1 accent-[var(--bronze)]" />
          <span>
            <span className="block font-semibold">DNS TXT record</span>
            <span className="text-muted-foreground">Add one TXT record at your DNS host. Works for any domain.</span>
          </span>
        </label>
        <label className="flex items-start gap-3 rounded-lg border border-border p-3 text-sm has-checked:border-bronze/60 has-checked:bg-bronze/5">
          <input type="radio" name="method" value="HTTP_FILE" defaultChecked={state?.values?.method === "HTTP_FILE"} className="mt-1 accent-[var(--bronze)]" />
          <span>
            <span className="block font-semibold">File on the website</span>
            <span className="text-muted-foreground">Serve a small text file under /.well-known/ on the site itself.</span>
          </span>
        </label>
      </fieldset>
      <SubmitButton pendingLabel="Adding domain" className="h-10 justify-self-start">
        Add domain
      </SubmitButton>
    </form>
  );
}
