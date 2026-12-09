/**
 * Free-scan limit shared by the scanner (lib/server/env.ts), the capabilities endpoint and the UI
 * copy, so the "N free scans a day" wording follows SCAN_DAILY_LIMIT instead of a second constant.
 * No server-only imports: the UI uses the default and the formatter.
 */
export const DEFAULT_SCAN_DAILY_LIMIT = 3;

/** SCAN_DAILY_LIMIT as the scanner will read it; anything that is not a positive integer falls back. */
export function scanDailyLimitFromEnv(
  raw: string | undefined = process.env.SCAN_DAILY_LIMIT,
): number {
  const value = raw?.trim();
  if (!value) return DEFAULT_SCAN_DAILY_LIMIT;
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 1_000_000 ? n : DEFAULT_SCAN_DAILY_LIMIT;
}

/** "3 scans a day", "1 scan a day". */
export function scansADay(limit: number = DEFAULT_SCAN_DAILY_LIMIT): string {
  return `${limit} ${limit === 1 ? 'scan' : 'scans'} a day`;
}

/** "3 free scans a day", "1 free scan a day". */
export function freeScansLabel(limit: number = DEFAULT_SCAN_DAILY_LIMIT): string {
  return `${limit} free ${limit === 1 ? 'scan' : 'scans'} a day`;
}
