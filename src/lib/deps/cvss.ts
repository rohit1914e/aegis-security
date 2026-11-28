import type { Severity } from "@/generated/prisma/enums";

/**
 * CVSS v3.0/v3.1 base score from a vector string, per the FIRST specification
 * (https://www.first.org/cvss/v3.1/specification-document, section 7).
 * OSV records carry the vector, not the number, so we compute it.
 */
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

/** Round up to one decimal, avoiding floating-point artefacts (CVSS 3.1 Appendix A). */
export function roundUp(x: number): number {
  const i = Math.round(x * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
}

export function cvss3BaseScore(vector: string): number | null {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec(vector.trim());
  if (!m) return null;
  const parts = new Map<string, string>();
  for (const p of m[1].split("/")) {
    const [k, v] = p.split(":");
    if (!k || !v || parts.has(k)) return null;
    parts.set(k, v);
  }
  const get = (k: string) => parts.get(k) ?? "";
  const scope = get("S");
  if (scope !== "U" && scope !== "C") return null;
  const av = W.AV[get("AV") as keyof typeof W.AV];
  const ac = W.AC[get("AC") as keyof typeof W.AC];
  const ui = W.UI[get("UI") as keyof typeof W.UI];
  const pr = { N: 0.85, L: scope === "C" ? 0.68 : 0.62, H: scope === "C" ? 0.5 : 0.27 }[get("PR")];
  const c = W.CIA[get("C") as keyof typeof W.CIA];
  const i = W.CIA[get("I") as keyof typeof W.CIA];
  const a = W.CIA[get("A") as keyof typeof W.CIA];
  if ([av, ac, ui, pr, c, i, a].some((x) => x === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac! * pr! * ui;
  if (impact <= 0) return 0;
  return scope === "U" ? roundUp(Math.min(impact + exploitability, 10)) : roundUp(Math.min(1.08 * (impact + exploitability), 10));
}

export function severityFromScore(score: number): Severity {
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  if (score > 0) return "LOW";
  return "INFO";
}
