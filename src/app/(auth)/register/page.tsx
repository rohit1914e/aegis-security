import type { Metadata } from "next";
import Link from "next/link";
import { redirect } from "next/navigation";
import { getCurrentUser, safeNext } from "@/lib/auth";
import { RegisterForm } from "../auth-forms";

export const metadata: Metadata = { title: "Create an account" };

export default async function RegisterPage({ searchParams }: PageProps<"/register">) {
  const { next } = await searchParams;
  const target = safeNext(next, "/onboarding");
  if (await getCurrentUser()) redirect(target);
  return (
    <div className="w-full max-w-sm">
      <h1 className="text-3xl font-extrabold">Create an account</h1>
      <p className="mt-2 text-muted-foreground">You&apos;ll set up a workspace for your domains next.</p>
      <RegisterForm next={target} />
      <p className="mt-8 text-sm text-muted-foreground">
        Already have an account?{" "}
        <Link href={`/login?next=${encodeURIComponent(target)}`} className="text-bronze underline-offset-4 hover:underline">
          Sign in
        </Link>
      </p>
    </div>
  );
}
