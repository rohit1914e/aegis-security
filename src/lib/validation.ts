import { z } from "zod";
import { SCAN_INTERVALS } from "@/lib/scheduler-config";

export const emailSchema = z.string().trim().toLowerCase().email("Enter a valid email address").max(254);

export const registerSchema = z.object({
  name: z.string().trim().min(2, "Enter your name").max(80),
  email: emailSchema,
  password: z.string().min(10, "Use at least 10 characters").max(128),
});

export const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1, "Enter your password").max(128),
});

export const RESERVED_SLUGS = new Set(["new", "api", "w", "login", "register", "onboarding", "invite", "settings", "methodology"]);

export const workspaceSchema = z.object({
  name: z.string().trim().min(2, "Enter a workspace name").max(80),
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .min(3, "Use at least 3 characters")
    .max(40)
    .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/, "Use lowercase letters, numbers and single hyphens")
    .refine((s) => !RESERVED_SLUGS.has(s), "That address is reserved"),
});

export const scheduleSchema = z.object({
  interval: z.union([z.literal("manual"), z.enum(SCAN_INTERVALS.map(String) as [string, ...string[]])]),
});

export const projectSchema = z.object({
  project: z
    .string()
    .trim()
    .min(1, "Name the project these dependencies belong to")
    .max(60, "Keep the project name under 60 characters")
    .regex(/^[\w .@/-]+$/, "Use letters, numbers, spaces and . _ - / @"),
});

export const inviteSchema = z.object({
  email: emailSchema,
  role: z.enum(["OWNER", "EDITOR", "VIEWER"]),
});

export function fieldErrors(error: z.ZodError): Record<string, string> {
  const out: Record<string, string> = {};
  for (const issue of error.issues) {
    const key = String(issue.path[0] ?? "form");
    out[key] ??= issue.message;
  }
  return out;
}
