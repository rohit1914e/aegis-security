import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "@/generated/prisma/client";

function createClient() {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error("DATABASE_URL is not set. Copy .env.example to .env and fill it in.");
  }
  // Pin every session to UTC. The driver adapter exchanges timestamps as UTC wall-clock
  // text, so a server whose default timezone is not UTC would otherwise store every
  // instant shifted by its offset (found when a local cluster defaulted to Asia/Calcutta).
  return new PrismaClient({ adapter: new PrismaPg({ connectionString, options: "-c TimeZone=UTC" }) });
}

const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient };

/** One client per process; reused across hot reloads in development. */
export const db = globalForPrisma.prisma ?? createClient();
if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = db;

/**
 * The underlying PostgreSQL SQLSTATE and message of a failed query. Prisma wraps
 * driver errors (e.g. a trigger's restrict_violation surfaces as P2003), so this
 * looks through the wrapper for the database's own code first.
 */
export function pgError(error: unknown): { code: string | null; message: string } {
  const seen = new Set<unknown>();
  let original: string | null = null;
  let fallback: string | null = null;
  let message = error instanceof Error ? error.message : String(error);
  const visit = (value: unknown) => {
    if (!value || typeof value !== "object" || seen.has(value)) return;
    seen.add(value);
    const v = value as Record<string, unknown>;
    if (typeof v.originalCode === "string") original ??= v.originalCode;
    if (typeof v.originalMessage === "string") message = v.originalMessage;
    if (typeof v.code === "string") fallback ??= v.code;
    for (const k of ["cause", "meta", "driverAdapterError"]) visit(v[k]);
  };
  visit(error);
  return { code: original ?? fallback, message };
}

export function pgErrorCode(error: unknown): string | null {
  return pgError(error).code;
}
