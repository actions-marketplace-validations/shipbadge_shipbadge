/**
 * Free-scan limit shared by the scanner (lib/server/env.ts), the capabilities endpoint and the UI
 * copy, so the "N free scans a day" wording follows SCAN_DAILY_LIMIT instead of a second constant.
 * No server-only imports: the UI uses the default and the formatter.
 */
export const DEFAULT_SCAN_DAILY_LIMIT = 3;

/** Scans the whole service runs per UTC day, by default (SCAN_GLOBAL_DAILY_CAP). */
export const DEFAULT_SCAN_GLOBAL_DAILY_CAP = 300;

/** Live (non-cached) scans of one target per UTC day, by default (SCAN_TARGET_DAILY_CAP). */
export const DEFAULT_SCAN_TARGET_DAILY_CAP = 20;

/** Capacity settings are whole numbers in this range (they are also sent to SQL as bounded parameters). */
export const CAP_MIN = 1;
export const CAP_MAX = 100_000;

/**
 * A capacity setting read from an environment variable. Anything that is not a whole number in
 * 1..100000 (empty, text, 0, negative, fractional, too large) gives the fallback: a bad value in
 * the hosting console must never break scanning.
 */
export function lenientCap(raw: string | undefined, fallback: number): number {
  const value = raw?.trim();
  if (!value) return fallback;
  const n = Number(value);
  return Number.isInteger(n) && n >= CAP_MIN && n <= CAP_MAX ? n : fallback;
}

/**
 * The per-IP daily scan limit as the scanner will read it: SCAN_IP_DAILY_LIMIT, or the older name
 * SCAN_DAILY_LIMIT when that is empty. Anything that is not a whole number in 1..100000 falls back.
 */
export function scanDailyLimitFromEnv(
  raw: string | undefined = process.env.SCAN_IP_DAILY_LIMIT || process.env.SCAN_DAILY_LIMIT,
): number {
  return lenientCap(raw, DEFAULT_SCAN_DAILY_LIMIT);
}

/** "3 scans a day", "1 scan a day". */
export function scansADay(limit: number = DEFAULT_SCAN_DAILY_LIMIT): string {
  return `${limit} ${limit === 1 ? 'scan' : 'scans'} a day`;
}

/** "3 free scans a day", "1 free scan a day". */
export function freeScansLabel(limit: number = DEFAULT_SCAN_DAILY_LIMIT): string {
  return `${limit} free ${limit === 1 ? 'scan' : 'scans'} a day`;
}
