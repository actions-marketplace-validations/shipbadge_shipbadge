import 'server-only';

/**
 * Share-link settings, read lazily by the share route only: a bad value falls back to the default
 * and can never affect a scan (these are not part of the scanner's environment schema).
 */
function intFromEnv(name: string, fallback: number, max: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) return fallback;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= max ? n : fallback;
}

export interface ShareLimits {
  /** Links one client may create per UTC day. */
  client: number;
  /** Links one network (IPv4 /24, IPv6 /48) may create per UTC day. */
  wide: number;
  /** Links the whole service may create per UTC day. */
  global: number;
}

export function getShareLimits(): ShareLimits {
  return {
    client: intFromEnv('SHARE_DAILY_LIMIT', 10, 1000),
    wide: intFromEnv('SHARE_DAILY_LIMIT_WIDE', 30, 10_000),
    global: intFromEnv('SHARE_GLOBAL_DAILY_CAP', 300, 100_000),
  };
}

/** How long a shared report stays public. */
export const SHARE_TTL_DAYS = 30;

/** A cached report older than this is never shared (the cache keeps rows for 2 days at most). */
export const SHARE_MAX_REPORT_AGE_SEC = 2 * 24 * 60 * 60;
