"use client";

import { ActionButton } from "@/components/app/action-button";
import { markAlertReadAction, markAllReadAction } from "../actions";

export function MarkRead({ slug, id, read }: { slug: string; id: string; read: boolean }) {
  return (
    <ActionButton variant="ghost" size="sm" action={() => markAlertReadAction(slug, id, !read)}>
      {read ? "Mark unread" : "Mark read"}
    </ActionButton>
  );
}

export function MarkAllRead({ slug, disabled }: { slug: string; disabled: boolean }) {
  return (
    <ActionButton variant="outline" action={() => markAllReadAction(slug)} disabled={disabled}>
      Mark all as read
    </ActionButton>
  );
}
