"use server";

import { redirect } from "next/navigation";
import { db } from "@/lib/db";
import { createSession, destroySession, hashPassword, safeNext, verifyPassword } from "@/lib/auth";
import { clientIp, rateLimit } from "@/lib/rate-limit";
import { fieldErrors, loginSchema, registerSchema } from "@/lib/validation";
import type { FormState } from "@/components/form";

export async function registerAction(_prev: FormState | undefined, formData: FormData): Promise<FormState> {
  const raw = Object.fromEntries(formData) as Record<string, string>;
  const values = { name: raw.name ?? "", email: raw.email ?? "" };
  if (!(await rateLimit(`register:${await clientIp()}`, 8, 3600))) {
    return { message: "Too many sign-ups from this network. Try again in an hour.", values };
  }
  const parsed = registerSchema.safeParse(raw);
  if (!parsed.success) return { errors: fieldErrors(parsed.error), values };
  const { name, email, password } = parsed.data;
  if (await db.user.findUnique({ where: { email }, select: { id: true } })) {
    return { errors: { email: "An account with this email already exists. Sign in instead." }, values };
  }
  const user = await db.user.create({ data: { name, email, passwordHash: await hashPassword(password) } });
  await createSession(user.id);
  redirect(safeNext(raw.next, "/onboarding"));
}

export async function loginAction(_prev: FormState | undefined, formData: FormData): Promise<FormState> {
  const raw = Object.fromEntries(formData) as Record<string, string>;
  const values = { email: raw.email ?? "" };
  const parsed = loginSchema.safeParse(raw);
  if (!parsed.success) return { errors: fieldErrors(parsed.error), values };
  const { email, password } = parsed.data;
  const ip = await clientIp();
  if (!(await rateLimit(`login:ip:${ip}`, 30, 900)) || !(await rateLimit(`login:email:${email}`, 8, 900))) {
    return { message: "Too many sign-in attempts. Wait 15 minutes and try again.", values };
  }
  const user = await db.user.findUnique({ where: { email } });
  if (!(await verifyPassword(password, user?.passwordHash ?? null)) || !user) {
    return { message: "That email and password don't match an account.", values };
  }
  await createSession(user.id);
  redirect(safeNext(raw.next, "/w"));
}

export async function logoutAction() {
  await destroySession();
  redirect("/");
}
