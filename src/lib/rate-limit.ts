import "server-only";
import { headers } from "next/headers";
import { db } from "@/lib/db";

/** Multiplies every limit. Only raised for automated test runs that sign up many accounts from one IP. */
const SCALE = Math.max(1, Number(process.env.RATE_LIMIT_SCALE ?? 1) || 1);

/**
 * Fixed-window rate limit stored in PostgreSQL, so it holds across every
 * server instance without needing Redis. One atomic upsert per check.
 */
export async function rateLimit(key: string, limit: number, windowSeconds: number): Promise<boolean> {
  const rows = await db.$queryRaw<{ count: number }[]>`
    INSERT INTO "RateLimit" ("key", "windowStart", "count")
    VALUES (${key}, now(), 1)
    ON CONFLICT ("key") DO UPDATE SET
      "count" = CASE WHEN "RateLimit"."windowStart" < now() - make_interval(secs => ${windowSeconds})
                     THEN 1 ELSE "RateLimit"."count" + 1 END,
      "windowStart" = CASE WHEN "RateLimit"."windowStart" < now() - make_interval(secs => ${windowSeconds})
                     THEN now() ELSE "RateLimit"."windowStart" END
    RETURNING "count"`;
  return rows[0].count <= limit * SCALE;
}

/** How many reverse proxies sit in front of the app (Vercel, Render and most PaaS: 1). */
const PROXY_HOPS = Math.max(1, Number(process.env.TRUSTED_PROXY_HOPS ?? 1) || 1);

/**
 * The client address as seen by our own proxy. Proxies append to X-Forwarded-For,
 * so the left-most entries can be forged by the client; we count from the right.
 */
export async function clientIp(): Promise<string> {
  const h = await headers();
  const chain = (h.get("x-forwarded-for") ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return chain[chain.length - PROXY_HOPS] ?? chain[0] ?? h.get("x-real-ip") ?? "local";
}
