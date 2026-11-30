/** Scan intervals a domain can be scheduled at, in hours. Shared by the UI, validation and the scheduler. */
export const SCAN_INTERVALS = [6, 12, 24, 72, 168] as const;

export const INTERVAL_LABEL: Record<number, string> = { 6: "Every 6 hours", 12: "Every 12 hours", 24: "Daily", 72: "Every 3 days", 168: "Weekly" };
