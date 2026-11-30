import type { Role } from "@/generated/prisma/enums";

/**
 * Who may do what. Checked in every server action and route; the UI only
 * hides what a role can't use, it never decides access.
 */
const MATRIX = {
  "workspace.manage": ["OWNER"],
  "members.manage": ["OWNER"],
  "domains.manage": ["OWNER", "EDITOR"],
  "scans.run": ["OWNER", "EDITOR"],
  "deps.upload": ["OWNER", "EDITOR"],
  "alerts.update": ["OWNER", "EDITOR", "VIEWER"],
} as const satisfies Record<string, readonly Role[]>;

export type Permission = keyof typeof MATRIX;

export function can(role: Role, permission: Permission): boolean {
  return (MATRIX[permission] as readonly Role[]).includes(role);
}

export const ROLES: Role[] = ["OWNER", "EDITOR", "VIEWER"];

export const ROLE_LABEL: Record<Role, string> = { OWNER: "Owner", EDITOR: "Editor", VIEWER: "Viewer" };

export const ROLE_DESCRIPTION: Record<Role, string> = {
  OWNER: "Everything, including members and deleting the workspace.",
  EDITOR: "Add and verify domains, run and schedule scans, upload lockfiles.",
  VIEWER: "Read scans, alerts and analytics, and download reports.",
};
