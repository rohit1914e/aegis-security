"use client";

import { ActionButton } from "@/components/app/action-button";
import { acceptInviteAction } from "./actions";

export function AcceptButton({ token }: { token: string }) {
  return (
    <ActionButton size="lg" pendingLabel="Joining" action={() => acceptInviteAction(token)}>
      Accept invitation
    </ActionButton>
  );
}
