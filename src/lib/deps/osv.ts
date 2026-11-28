import { z } from "zod";
import type { Severity } from "@/generated/prisma/enums";
import { cvss3BaseScore, severityFromScore } from "@/lib/deps/cvss";
import type { Pkg } from "@/lib/deps/parse";

/**
 * OSV.dev client. /v1/querybatch returns only vulnerability IDs per package,
 * so full records come from /v1/vulns/{id}, cached by the caller.
 * Docs: https://google.github.io/osv.dev/api/
 */

const BATCH = 1000;
const MAX_PAGES = 10;

const batchResponse = z.object({
  results: z.array(
    z.object({
      vulns: z.array(z.object({ id: z.string() })).optional(),
      next_page_token: z.string().optional(),
    }),
  ),
});

const severityEntry = z.object({ type: z.string(), score: z.string() });
export const osvRecord = z
  .object({
    id: z.string(),
    summary: z.string().optional(),
    details: z.string().optional(),
    aliases: z.array(z.string()).optional(),
    withdrawn: z.string().optional(),
    severity: z.array(severityEntry).optional(),
    database_specific: z.record(z.string(), z.unknown()).optional(),
    affected: z
      .array(
        z.object({
          package: z.object({ name: z.string(), ecosystem: z.string() }).optional(),
          severity: z.array(severityEntry).optional(),
          ranges: z.array(z.object({ type: z.string(), events: z.array(z.record(z.string(), z.string())) })).optional(),
          database_specific: z.record(z.string(), z.unknown()).optional(),
        }),
      )
      .optional(),
  })
  .loose();
export type OsvRecord = z.infer<typeof osvRecord>;

export type OsvClient = {
  queryBatch(pkgs: Pkg[]): Promise<string[][]>;
  getVuln(id: string): Promise<OsvRecord>;
};

export class OsvError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OsvError";
  }
}

export function osvBaseUrl(): string {
  return (process.env.OSV_API_URL || "https://api.osv.dev").replace(/\/$/, "");
}

async function call(url: string, init: RequestInit): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: AbortSignal.timeout(20_000), headers: { "content-type": "application/json", ...(init.headers ?? {}) } });
  } catch (e) {
    throw new OsvError(`Couldn't reach OSV.dev: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (!res.ok) throw new OsvError(`OSV.dev answered ${res.status} for ${new URL(url).pathname}`);
  return res.json();
}

export function httpOsvClient(base = osvBaseUrl()): OsvClient {
  return {
    async queryBatch(pkgs) {
      const ids: string[][] = pkgs.map(() => []);
      for (let start = 0; start < pkgs.length; start += BATCH) {
        const slice = pkgs.slice(start, start + BATCH);
        const query = (p: Pkg, page_token?: string) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version, ...(page_token ? { page_token } : {}) });
        let pending = slice.map((p, i) => ({ index: start + i, pkg: p, token: undefined as string | undefined }));
        for (let page = 0; pending.length && page < MAX_PAGES; page++) {
          const body = batchResponse.parse(await call(`${base}/v1/querybatch`, { method: "POST", body: JSON.stringify({ queries: pending.map((q) => query(q.pkg, q.token)) }) }));
          if (body.results.length !== pending.length) throw new OsvError("OSV.dev returned a different number of results than queries");
          const next: typeof pending = [];
          body.results.forEach((r, i) => {
            ids[pending[i].index].push(...(r.vulns ?? []).map((v) => v.id));
            if (r.next_page_token) next.push({ ...pending[i], token: r.next_page_token });
          });
          pending = next;
        }
      }
      return ids.map((l) => [...new Set(l)]);
    },
    async getVuln(id) {
      if (!/^[A-Za-z0-9._:-]{3,100}$/.test(id)) throw new OsvError(`Unexpected vulnerability id ${id.slice(0, 40)}`);
      return osvRecord.parse(await call(`${base}/v1/vulns/${encodeURIComponent(id)}`, { method: "GET" }));
    },
  };
}

const GHSA: Record<string, Severity> = { CRITICAL: "CRITICAL", HIGH: "HIGH", MODERATE: "MEDIUM", MEDIUM: "MEDIUM", LOW: "LOW" };

export type Rated = { severity: Severity; score: number | null; vector: string | null; source: string };

/**
 * How bad a vulnerability is for one affected package:
 *  1. a CVSS v3 vector (package-specific first, then record-level) -> computed base score;
 *  2. otherwise the database's own label (e.g. GitHub's CRITICAL/HIGH/MODERATE/LOW);
 *  3. malicious-package reports (MAL-...) are critical;
 *  4. otherwise "unrated", treated as medium so it isn't hidden.
 */
export function rate(record: OsvRecord, pkg: Pkg): Rated {
  const affected = record.affected?.find((a) => a.package?.name === pkg.name && a.package?.ecosystem === pkg.ecosystem);
  for (const list of [affected?.severity, record.severity]) {
    const v3 = list?.find((s) => s.type === "CVSS_V3");
    if (v3) {
      const score = cvss3BaseScore(v3.score);
      if (score !== null) return { severity: severityFromScore(score), score, vector: v3.score, source: v3.score.startsWith("CVSS:3.1") ? "CVSS 3.1" : "CVSS 3.0" };
    }
  }
  const label = [record.database_specific?.severity, affected?.database_specific?.severity].find((s) => typeof s === "string") as string | undefined;
  if (label && GHSA[label.toUpperCase()]) return { severity: GHSA[label.toUpperCase()], score: null, vector: null, source: "Advisory database rating" };
  if (record.id.startsWith("MAL-")) return { severity: "CRITICAL", score: null, vector: null, source: "Malicious package report" };
  const v4 = [...(affected?.severity ?? []), ...(record.severity ?? [])].find((s) => s.type === "CVSS_V4");
  return { severity: "MEDIUM", score: null, vector: v4?.score ?? null, source: "Unrated by the source (treated as medium)" };
}

/** Versions that fix the vulnerability for this package, from the affected ranges. */
export function fixedVersions(record: OsvRecord, pkg: Pkg): string[] {
  const out = new Set<string>();
  for (const a of record.affected ?? []) {
    if (a.package?.name !== pkg.name || a.package?.ecosystem !== pkg.ecosystem) continue;
    for (const r of a.ranges ?? []) for (const e of r.events) if (e.fixed) out.add(e.fixed);
  }
  return [...out];
}
