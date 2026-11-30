import type { Metadata } from "next";
import { Brand } from "@/components/brand";
import { requireUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { ROLE_DESCRIPTION, ROLE_LABEL } from "@/lib/permissions";
import { hashToken } from "@/lib/tokens";
import { AcceptButton } from "./accept-button";

export const metadata: Metadata = { title: "Invitation", robots: { index: false } };

export default async function InvitePage({ params }: PageProps<"/invite/[token]">) {
  const { token } = await params;
  const user = await requireUser(`/invite/${token}`);
  const inv = await db.invitation.findUnique({ where: { tokenHash: hashToken(token) }, include: { workspace: { select: { name: true } } } });
  const valid = inv && !inv.acceptedAt && inv.expiresAt > new Date();
  const mine = valid && inv.email.toLowerCase() === user.email.toLowerCase();
  return (
    <main className="guilloche flex min-h-dvh flex-col items-center justify-center px-4 py-12">
      <div className="w-full max-w-md">
        <Brand />
        {!valid ? (
          <>
            <h1 className="mt-10 text-3xl font-extrabold">Invitation not valid</h1>
            <p className="mt-2 text-muted-foreground">It has expired, was revoked, or was already used. Ask the workspace owner for a new one.</p>
          </>
        ) : !mine ? (
          <>
            <h1 className="mt-10 text-3xl font-extrabold">Wrong account</h1>
            <p className="mt-2 text-muted-foreground">This invitation was sent to a different email address than the one you are signed in with ({user.email}). Sign in with the invited account to accept it.</p>
          </>
        ) : (
          <>
            <h1 className="mt-10 text-3xl font-extrabold">Join {inv.workspace.name}</h1>
            <p className="mt-2 text-muted-foreground">
              {inv.invitedBy} invited you as <strong>{ROLE_LABEL[inv.role]}</strong>. {ROLE_DESCRIPTION[inv.role]}
            </p>
            <div className="mt-6">
              <AcceptButton token={token} />
            </div>
          </>
        )}
      </div>
    </main>
  );
}
