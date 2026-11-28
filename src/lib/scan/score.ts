import type { Severity } from "@/generated/prisma/enums";
import type { FindingDraft } from "@/lib/scan/analyze";

/**
 * The scoring rubric. Documented in the README and on /methodology; change both together.
 *
 *  - Every scan starts at 100.
 *  - Each finding subtracts points by severity: critical 40, high 15, medium 6, low 2, info 0.
 *  - Cookie findings together subtract at most 12, so a site that sets many
 *    cookies isn't scored as if each were a separate site-wide problem.
 *  - The score never goes below 0.
 *  - Grade from score: A 90+, B 80-89, C 70-79, D 55-69, F below 55.
 *  - Any critical finding makes the grade F, whatever the score (one expired
 *    certificate or missing HTTPS is enough to break the site for visitors).
 */
export const DEDUCTION: Record<Severity, number> = { CRITICAL: 40, HIGH: 15, MEDIUM: 6, LOW: 2, INFO: 0 };
export const COOKIE_CAP = 12;
export const GRADE_BANDS = [
  { grade: "A", min: 90 },
  { grade: "B", min: 80 },
  { grade: "C", min: 70 },
  { grade: "D", min: 55 },
  { grade: "F", min: 0 },
] as const;

export type Grade = (typeof GRADE_BANDS)[number]["grade"];
export type ScoredFinding = FindingDraft & { deduction: number };

export const SEVERITY_ORDER: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const severityRank = (s: Severity) => SEVERITY_ORDER.indexOf(s);

export function scoreFindings(findings: FindingDraft[]): { score: number; grade: Grade; findings: ScoredFinding[] } {
  let cookieBudget = COOKIE_CAP;
  // Most severe first, so the cookie cap trims the least important findings.
  const ordered = [...findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.key.localeCompare(b.key));
  const scored = ordered.map((f) => {
    let deduction = DEDUCTION[f.severity];
    if (f.category === "COOKIES") {
      deduction = Math.min(deduction, cookieBudget);
      cookieBudget -= deduction;
    }
    return { ...f, deduction };
  });
  const score = Math.max(0, 100 - scored.reduce((sum, f) => sum + f.deduction, 0));
  let grade: Grade = GRADE_BANDS.find((b) => score >= b.min)!.grade;
  if (findings.some((f) => f.severity === "CRITICAL")) grade = "F";
  return { score, grade, findings: scored };
}
