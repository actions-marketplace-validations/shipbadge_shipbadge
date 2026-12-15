/**
 * Free-scan limit shared by the scanner (lib/server/env.ts), the capabilities endpoint and the UI
 * copy, so the "N free scans a day" wording follows SCAN_DAILY_LIMIT instead of a second constant.
 * No server-only imports: the UI uses the default and the formatter.
 */
export const DEFAULT_SCAN_DAILY_LIMIT = 10;

/** Scans the whole service runs per UTC day, by default (SCAN_GLOBAL_DAILY_CAP). */
export const DEFAULT_SCAN_GLOBAL_DAILY_CAP = 300;

/** Live (non-cached) scans of one target per UTC day, by default (SCAN_TARGET_DAILY_CAP). */
export const DEFAULT_SCAN_TARGET_DAILY_CAP = 20;

/** Capacity settings are whole numbers in this range (they are also sent to SQL as bounded parameters). */
export const CAP_MIN = 1;
export const CAP_MAX = 100_000;

/** A whole number in CAP_MIN..CAP_MAX from a setting, or null when it is empty or not usable. */
function validCap(raw: string | undefined): number | null {
  const value = raw?.trim();
  if (!value) return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= CAP_MIN && n <= CAP_MAX ? n : null;
}

const warned = new Set<string>();

/** One warning per distinct bad setting (the settings are re-read on every request). */
function warnIgnored(name: string, raw: string): void {
  const key = `${name}=${raw}`;
  if (warned.has(key)) return;
  warned.add(key);
  console.warn(
    JSON.stringify({
      event: 'scan_setting_ignored',
      name,
      value: raw.slice(0, 40),
      allowed: `whole number ${CAP_MIN} to ${CAP_MAX}`,
    }),
  );
}

/**
 * A capacity setting read from an environment variable. Anything that is not a whole number in
 * 1..100000 (text, 0, negative, fractional, too large) gives the fallback and logs one warning
 * naming the setting; an empty value is simply unset. A bad value in the hosting console must
 * never break scanning.
 */
export function lenientCap(raw: string | undefined, fallback: number, name?: string): number {
  const n = validCap(raw);
  if (n !== null) return n;
  if (name && raw?.trim()) warnIgnored(name, raw.trim());
  return fallback;
}

/**
 * The per-IP daily scan limit as the scanner will read it: SCAN_IP_DAILY_LIMIT when it is usable,
 * else the older name SCAN_DAILY_LIMIT when that is usable, else the default.
 */
export function scanDailyLimitFromEnv(
  ip: string | undefined = process.env.SCAN_IP_DAILY_LIMIT,
  legacy: string | undefined = process.env.SCAN_DAILY_LIMIT,
): number {
  const fromIp = validCap(ip);
  if (fromIp !== null) return fromIp;
  if (ip?.trim()) warnIgnored('SCAN_IP_DAILY_LIMIT', ip.trim());
  return lenientCap(legacy, DEFAULT_SCAN_DAILY_LIMIT, 'SCAN_DAILY_LIMIT');
}

/** "10 scans a day", "1 scan a day". */
export function scansADay(limit: number = DEFAULT_SCAN_DAILY_LIMIT): string {
  return `${limit} ${limit === 1 ? 'scan' : 'scans'} a day`;
}

/** "10 free scans a day", "1 free scan a day". */
export function freeScansLabel(limit: number = DEFAULT_SCAN_DAILY_LIMIT): string {
  return `${limit} free ${limit === 1 ? 'scan' : 'scans'} a day`;
}
