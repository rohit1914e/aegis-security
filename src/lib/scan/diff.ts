import type { Severity } from "@/generated/prisma/enums";
import type { AlertDraft } from "@/lib/alerts";
import { severityRank } from "@/lib/scan/score";
import type { Observations } from "@/lib/scan/types";

type Keyed = { key: string; severity: Severity; title: string };

export type FindingDiff<T extends Keyed> = { added: T[]; fixed: Keyed[]; kept: T[] };

/** Compares a scan's findings with the previous completed scan's, by stable key. */
export function diffFindings<T extends Keyed>(previous: Keyed[] | null, current: T[]): FindingDiff<T> {
  if (!previous) return { added: [], fixed: [], kept: current };
  const before = new Map(previous.map((f) => [f.key, f]));
  const now = new Set(current.map((f) => f.key));
  return {
    added: current.filter((f) => !before.has(f.key)),
    kept: current.filter((f) => before.has(f.key)),
    fixed: previous.filter((f) => !now.has(f.key)),
  };
}

/** Findings that mean a protective header went away (or was disabled) since the last scan. */
const HEADER_REMOVAL = /^headers\.(hsts\.(missing|disabled)|csp\.(missing|report-only)|framing\.missing|nosniff\.missing|referrer\.missing|permissions\.missing)$/;

/** Certificate expiry has its own alert (CERT_EXPIRING), deduplicated per certificate. */
const isExpiry = (f: Keyed) => f.key.startsWith("tls.cert.expires-") || f.key === "tls.cert.expired";

const worst = (list: Keyed[]): Severity => list.reduce<Severity>((w, f) => (severityRank(f.severity) < severityRank(w) ? f.severity : w), "INFO");
const atLeastMedium = (f: Keyed) => severityRank(f.severity) <= severityRank("MEDIUM");
const bullet = (list: Keyed[]) => list.map((f) => `- ${f.title}`).join("\n");

export type ScanSummary = { id: string; score: number; grade: string };

/** Decides which alerts a finished scan raises. Pure, so each condition is unit-tested. */
export function alertsForScan(input: {
  workspaceId: string;
  domainId: string;
  hostname: string;
  scan: ScanSummary;
  previous: ScanSummary | null;
  diff: FindingDiff<Keyed>;
  observations: Observations;
}): AlertDraft[] {
  const { workspaceId, domainId, hostname, scan, previous, diff, observations } = input;
  const base = { workspaceId, domainId, link: `/scans/${scan.id}` };
  const out: AlertDraft[] = [];

  const tls = observations.tls;
  if (tls.ok && tls.leaf.daysLeft <= 30) {
    const d = tls.leaf.daysLeft;
    const bucket = d < 0 ? "expired" : d <= 7 ? "7" : d <= 14 ? "14" : "30";
    out.push({
      ...base,
      kind: "CERT_EXPIRING",
      severity: d < 0 ? "CRITICAL" : d <= 7 ? "HIGH" : d <= 14 ? "MEDIUM" : "LOW",
      title: d < 0 ? `The certificate for ${hostname} has expired` : `The certificate for ${hostname} expires in ${d} day${d === 1 ? "" : "s"}`,
      body: `Valid until ${tls.leaf.validTo.slice(0, 10)}, issued by ${tls.leaf.issuer}. Renew it before visitors see a browser warning.`,
      // One alert per certificate per threshold: renewing (a new fingerprint) resets it.
      dedupKey: `cert:${domainId}:${tls.leaf.fingerprint256}:${bucket}`,
    });
  }

  if (!previous) {
    const serious = diff.kept.filter((f) => !isExpiry(f) && severityRank(f.severity) <= severityRank("HIGH"));
    if (serious.length) {
      out.push({
        ...base,
        kind: "NEW_ISSUE",
        severity: worst(serious),
        title: `First scan of ${hostname} found ${serious.length} serious issue${serious.length === 1 ? "" : "s"}`,
        body: bullet(serious),
        dedupKey: `first:${scan.id}`,
      });
    }
    return out;
  }

  const removed = diff.added.filter((f) => HEADER_REMOVAL.test(f.key));
  if (removed.length) {
    out.push({
      ...base,
      kind: "HEADER_REMOVED",
      severity: worst(removed),
      title: `${hostname} stopped sending ${removed.length === 1 ? "a security header" : `${removed.length} security headers`}`,
      body: `Since the previous scan:\n${bullet(removed)}`,
      dedupKey: `header-removed:${scan.id}`,
    });
  }

  const others = diff.added.filter((f) => !HEADER_REMOVAL.test(f.key) && !isExpiry(f) && atLeastMedium(f));
  if (others.length) {
    out.push({
      ...base,
      kind: "NEW_ISSUE",
      severity: worst(others),
      title: `${others.length} new issue${others.length === 1 ? "" : "s"} on ${hostname}`,
      body: bullet(others),
      dedupKey: `new-issue:${scan.id}`,
    });
  }

  const order = "ABCDF";
  if (previous.score - scan.score >= 10 || order.indexOf(scan.grade) > order.indexOf(previous.grade)) {
    out.push({
      ...base,
      kind: "SCORE_DROP",
      severity: scan.grade === "F" ? "HIGH" : "MEDIUM",
      title: `${hostname} dropped from ${previous.grade} (${previous.score}) to ${scan.grade} (${scan.score})`,
      body: diff.added.length ? `New since the previous scan:\n${bullet(diff.added)}` : "No new findings; existing ones got worse.",
      dedupKey: `score-drop:${scan.id}`,
    });
  }
  return out;
}
