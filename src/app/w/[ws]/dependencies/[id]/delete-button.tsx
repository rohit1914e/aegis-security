"use client";

import { ActionButton } from "@/components/app/action-button";
import { deleteDependencyScanAction } from "../../actions";

export function DeleteUpload({ slug, id }: { slug: string; id: string }) {
  return (
    <ActionButton variant="outline" confirm="Delete this upload and its results?" action={() => deleteDependencyScanAction(slug, id)}>
      Delete
    </ActionButton>
  );
}
