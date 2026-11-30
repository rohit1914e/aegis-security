import type { Metadata } from "next";
import Link from "next/link";
import { Brand } from "@/components/brand";
import { requireUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { WorkspaceForm } from "./workspace-form";

export const metadata: Metadata = { title: "Create a workspace" };

export default async function OnboardingPage() {
  const user = await requireUser("/onboarding");
  const existing = await db.membership.findFirst({ where: { userId: user.id }, select: { workspace: { select: { slug: true, name: true } } } });
  return (
    <main className="guilloche flex min-h-dvh flex-col items-center justify-center px-4 py-12">
      <div className="w-full max-w-md">
        <Brand />
        <h1 className="mt-10 text-3xl font-extrabold">Create a workspace</h1>
        <p className="mt-2 text-muted-foreground">Domains, scans and alerts live in a workspace. You can invite teammates to it later.</p>
        <WorkspaceForm />
        {existing ? (
          <p className="mt-8 text-sm text-muted-foreground">
            Or go back to{" "}
            <Link href={`/w/${existing.workspace.slug}`} className="text-bronze underline-offset-4 hover:underline">
              {existing.workspace.name}
            </Link>
          </p>
        ) : null}
      </div>
    </main>
  );
}
