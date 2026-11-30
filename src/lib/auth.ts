import "server-only";
import { cache } from "react";
import { cookies } from "next/headers";
import { notFound, redirect } from "next/navigation";
import bcrypt from "bcryptjs";
import { db } from "@/lib/db";
import { hashToken, newToken } from "@/lib/tokens";
import { can, type Permission } from "@/lib/permissions";
import type { Role } from "@/generated/prisma/enums";

export const SESSION_COOKIE = "aegis_session";
const SESSION_DAYS = 30;

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

// Compared against when the email is unknown, so a missing account takes as long
// to reject as a wrong password (no user enumeration through timing).
let dummyHash: Promise<string> | null = null;
export async function verifyPassword(password: string, hash: string | null): Promise<boolean> {
  dummyHash ??= bcrypt.hash(newToken(), 12);
  const ok = await bcrypt.compare(password, hash ?? (await dummyHash));
  return hash !== null && ok;
}

export async function createSession(userId: string): Promise<void> {
  const token = newToken();
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86_400_000);
  await db.session.create({ data: { tokenHash: hashToken(token), userId, expiresAt } });
  (await cookies()).set(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production" && (process.env.APP_URL ?? "").startsWith("https://"),
    path: "/",
    expires: expiresAt,
  });
}

export async function destroySession(): Promise<void> {
  const jar = await cookies();
  const token = jar.get(SESSION_COOKIE)?.value;
  if (token) await db.session.deleteMany({ where: { tokenHash: hashToken(token) } });
  jar.delete(SESSION_COOKIE);
}

export type CurrentUser = { id: string; email: string; name: string };

export const getCurrentUser = cache(async (): Promise<CurrentUser | null> => {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return null;
  const session = await db.session.findUnique({
    where: { tokenHash: hashToken(token) },
    select: { expiresAt: true, user: { select: { id: true, email: true, name: true } } },
  });
  if (!session || session.expiresAt < new Date()) return null;
  return session.user;
});

export async function requireUser(next?: string): Promise<CurrentUser> {
  const user = await getCurrentUser();
  if (!user) redirect(next ? `/login?next=${encodeURIComponent(next)}` : "/login");
  return user;
}

/** A workspace the current user belongs to. 404 (not 403) for any other, so slugs can't be probed. */
export const requireWorkspace = cache(async (slug: string) => {
  const user = await requireUser(`/w/${slug}`);
  const membership = await db.membership.findFirst({
    where: { userId: user.id, workspace: { slug } },
    select: { id: true, role: true, emailAlerts: true, workspace: true },
  });
  if (!membership) notFound();
  const role: Role = membership.role;
  return { user, role, membership, workspace: membership.workspace };
});

export class PermissionError extends Error {
  constructor(public permission: Permission) {
    super("Your role doesn't allow this. Ask a workspace owner.");
    this.name = "PermissionError";
  }
}

/** requireWorkspace plus a permission check, for server actions. */
export async function requirePermission(slug: string, permission: Permission) {
  const ctx = await requireWorkspace(slug);
  if (!can(ctx.role, permission)) throw new PermissionError(permission);
  return ctx;
}

/**
 * For route handlers: the workspace and role, or null (the caller answers 404).
 * Unlike requireWorkspace it never redirects, so a PDF link opened while signed
 * out gets a plain 404 instead of an HTML login page.
 */
export async function workspaceForRoute(slug: string) {
  const user = await getCurrentUser();
  if (!user) return null;
  const membership = await db.membership.findFirst({ where: { userId: user.id, workspace: { slug } }, select: { role: true, workspace: true } });
  return membership ? { user, role: membership.role, workspace: membership.workspace } : null;
}

export function safeNext(next: unknown, fallback = "/w"): string {
  if (typeof next !== "string") return fallback;
  if (!next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return fallback;
  return next;
}
