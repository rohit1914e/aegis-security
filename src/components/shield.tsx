import { useId } from "react";
import { cn } from "@/lib/utils";

/** The outline of a heater shield, in a 100 x 120 box. */
export const SHIELD_PATH = "M50 4 L92 15 V56 C92 85 73 105 50 116 C27 105 8 85 8 56 V15 Z";

export const GRADE_COLOR: Record<string, string> = {
  A: "var(--grade-a)",
  B: "var(--grade-b)",
  C: "var(--grade-c)",
  D: "var(--grade-d)",
  F: "var(--grade-f)",
};

/**
 * Aegis' signature: a bronze heater shield that fills from the bottom to the
 * scan's score, tinted by grade, with the grade engraved in the middle.
 * Without a score it is drawn as an empty, dashed outline.
 */
export function Shield({ grade, score, size = 72, className, label }: { grade?: string | null; score?: number | null; size?: number; className?: string; label?: string }) {
  const clip = `shield-${useId().replace(/:/g, "")}`;
  const has = typeof score === "number" && grade;
  const color = has ? GRADE_COLOR[grade] : "var(--muted-foreground)";
  const level = has ? Math.max(4, Math.min(100, score)) : 0;
  const accessible = label ?? (has ? `Grade ${grade}, score ${score} out of 100` : "Not scanned yet");
  return (
    <svg viewBox="0 0 100 120" width={size} height={size * 1.2} role="img" aria-label={accessible} className={cn("shrink-0", className)}>
      <defs>
        <clipPath id={clip}>
          <path d={SHIELD_PATH} />
        </clipPath>
      </defs>
      <path d={SHIELD_PATH} fill="var(--card)" />
      {has ? (
        <g clipPath={`url(#${clip})`}>
          <rect className="shield-fill" x="0" y={120 - (level / 100) * 116} width="100" height={(level / 100) * 116 + 4} fill={color} opacity="0.22" />
          <line x1="0" x2="100" y1={120 - (level / 100) * 116} y2={120 - (level / 100) * 116} stroke={color} strokeWidth="1.5" opacity="0.7" />
        </g>
      ) : null}
      <path d={SHIELD_PATH} fill="none" stroke="var(--bronze)" strokeWidth={has ? 3 : 2} strokeDasharray={has ? undefined : "5 5"} strokeLinejoin="round" />
      <path d="M50 12 L84 21 V56 C84 80 68 97 50 107 C32 97 16 80 16 56 V21 Z" fill="none" stroke="var(--bronze)" strokeOpacity="0.35" strokeWidth="1" />
      <text x="50" y="70" textAnchor="middle" fontSize={has ? 44 : 30} fontWeight="800" fill={has ? color : "var(--muted-foreground)"} style={{ fontFamily: "var(--font-schibsted)" }}>
        {has ? grade : "?"}
      </text>
    </svg>
  );
}
