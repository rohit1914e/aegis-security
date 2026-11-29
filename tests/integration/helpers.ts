import type { Prisma } from "@/generated/prisma/client";
import { db } from "@/lib/db";
import { newVerificationToken } from "@/lib/verify";

export const ALL_TABLES = `"DependencyFinding","DependencyScan","OsvVulnerability","Finding","Scan","Alert","EmailMessage","Domain","Invitation","Membership","Session","Workspace","User","RateLimit"`;

export async function resetDb() {
  await db.$executeRawUnsafe(`TRUNCATE ${ALL_TABLES} CASCADE`);
}

let n = 0;
export async function makeWorkspace(name = "Test Co") {
  n++;
  const user = await db.user.create({ data: { email: `owner${n}-${Date.now()}@example.com`, name: "Owner", passwordHash: "x" } });
  const ws = await db.workspace.create({
    data: { name, slug: `ws-${n}-${Math.random().toString(36).slice(2, 7)}`, memberships: { create: { userId: user.id, role: "OWNER" } } },
  });
  return { ws, user };
}

export async function makeDomain(workspaceId: string, hostname: string, extra: Partial<Omit<Prisma.DomainUncheckedCreateInput, "workspaceId" | "hostname">> = {}) {
  return db.domain.create({
    data: { workspaceId, hostname, verificationToken: newVerificationToken(), status: "VERIFIED", verifiedAt: new Date(), lastCheckedAt: new Date(), ...extra },
  });
}
