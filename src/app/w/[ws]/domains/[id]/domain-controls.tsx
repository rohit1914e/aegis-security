"use client";

import { useTransition } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { ActionButton } from "@/components/app/action-button";
import { CopyButton } from "@/components/app/copy-button";
import { INTERVAL_LABEL, SCAN_INTERVALS } from "@/lib/scheduler-config";
import { deleteDomainAction, scanNowAction, setScheduleAction, setVerificationMethodAction, verifyDomainAction } from "../../actions";

type Method = "DNS_TXT" | "HTTP_FILE";

export function VerificationSteps(props: {
  slug: string;
  domainId: string;
  hostname: string;
  method: Method;
  recordName: string;
  value: string;
  fileUrl: string;
  canManage: boolean;
}) {
  const other: Method = props.method === "DNS_TXT" ? "HTTP_FILE" : "DNS_TXT";
  return (
    <div className="grid gap-5">
      {props.method === "DNS_TXT" ? (
        <ol className="grid gap-4 text-sm">
          <li>
            <p className="font-semibold">1. At your DNS host, add a TXT record</p>
            <dl className="mt-2 grid gap-2 rounded-lg border border-border bg-background/60 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <dt className="w-14 text-muted-foreground">Name</dt>
                <dd className="min-w-0 flex-1 font-mono break-all">{props.recordName}</dd>
                <CopyButton value={props.recordName} label="Copy name" />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <dt className="w-14 text-muted-foreground">Value</dt>
                <dd className="min-w-0 flex-1 font-mono break-all">{props.value}</dd>
                <CopyButton value={props.value} label="Copy value" />
              </div>
            </dl>
          </li>
          <li>
            <p className="font-semibold">2. Wait for it to publish, then check</p>
            <p className="mt-1 text-muted-foreground">New records usually appear within a few minutes; some hosts take up to an hour.</p>
          </li>
        </ol>
      ) : (
        <ol className="grid gap-4 text-sm">
          <li>
            <p className="font-semibold">1. Serve this file on the site</p>
            <dl className="mt-2 grid gap-2 rounded-lg border border-border bg-background/60 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <dt className="w-14 text-muted-foreground">URL</dt>
                <dd className="min-w-0 flex-1 font-mono break-all">{props.fileUrl}</dd>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <dt className="w-14 text-muted-foreground">Content</dt>
                <dd className="min-w-0 flex-1 font-mono break-all">{props.value}</dd>
                <CopyButton value={props.value} label="Copy content" />
              </div>
            </dl>
            <p className="mt-2 text-muted-foreground">It must be served by {props.hostname} itself; redirects to another host don&apos;t count.</p>
          </li>
          <li>
            <p className="font-semibold">2. Check the file</p>
          </li>
        </ol>
      )}
      {props.canManage ? (
        <div className="flex flex-wrap gap-2">
          <ActionButton action={() => verifyDomainAction(props.slug, props.domainId)} pendingLabel="Checking">
            Check ownership
          </ActionButton>
          <ActionButton variant="ghost" action={() => setVerificationMethodAction(props.slug, props.domainId, other)}>
            {other === "HTTP_FILE" ? "Use a file instead" : "Use a DNS record instead"}
          </ActionButton>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">An owner or editor can run the ownership check.</p>
      )}
    </div>
  );
}

export function ScanNowButton({ slug, domainId, running }: { slug: string; domainId: string; running: boolean }) {
  return (
    <ActionButton action={() => scanNowAction(slug, domainId)} pendingLabel="Starting scan" disabled={running}>
      {running ? "Scan running" : "Scan now"}
    </ActionButton>
  );
}

export function ScheduleSelect({ slug, domainId, current, disabled }: { slug: string; domainId: string; current: number | null; disabled: boolean }) {
  const [pending, start] = useTransition();
  const router = useRouter();
  return (
    <label className="grid gap-1.5 text-sm">
      <span className="font-medium">Scheduled scans</span>
      <select
        className="h-9 rounded-lg border border-input bg-input/30 px-2 text-sm disabled:opacity-50"
        defaultValue={current ? String(current) : "manual"}
        disabled={disabled || pending}
        onChange={(e) =>
          start(async () => {
            const r = await setScheduleAction(slug, domainId, e.target.value);
            if (r.ok) toast.success(r.message);
            else toast.error(r.message);
            router.refresh();
          })
        }
      >
        <option value="manual">Off (manual only)</option>
        {SCAN_INTERVALS.map((h) => (
          <option key={h} value={h}>
            {INTERVAL_LABEL[h]}
          </option>
        ))}
      </select>
    </label>
  );
}

export function DeleteDomainButton({ slug, domainId, hostname }: { slug: string; domainId: string; hostname: string }) {
  return (
    <ActionButton
      variant="destructive"
      action={() => deleteDomainAction(slug, domainId)}
      confirm={`Delete ${hostname} and its whole scan history? This can't be undone.`}
      pendingLabel="Deleting"
    >
      Delete domain
    </ActionButton>
  );
}
