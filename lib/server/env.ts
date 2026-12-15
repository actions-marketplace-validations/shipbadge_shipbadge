import 'server-only';
import { z } from 'zod';
import { loadScannerDenylist } from '../scanner/denylist';
import {
  DEFAULT_SCAN_DAILY_LIMIT,
  DEFAULT_SCAN_GLOBAL_DAILY_CAP,
  DEFAULT_SCAN_TARGET_DAILY_CAP,
  lenientCap,
  scanDailyLimitFromEnv,
} from '../limits';

/** Positive integer from a string env var; empty or missing falls back to the default. */
const intFromEnv = (fallback: number, min = 1, max = 1_000_000) =>
  z
    .string()
    .trim()
    .optional()
    .transform((v) => (v === undefined || v === '' ? fallback : Number(v)))
    .pipe(z.number().int().min(min).max(max));

/**
 * A capacity setting that can never fail validation: a bad value gives the fallback (see
 * lenientCap), so a typo in the hosting console cannot take scanning down.
 */
const capFromEnv = (name: string, fallback: number) =>
  z
    .string()
    .optional()
    .transform((v) => lenientCap(v, fallback, name));

/** Scanner settings only: nothing here belongs to payments or any marketplace. */
export const scannerEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).optional().default('development'),

  /** Optional opt-out list: comma-separated hostnames / suffixes the scanner refuses to touch. */
  SCANNER_DENYLIST: z.string().max(10_000).optional(),

  /** Whole-scan time budget for the engine. */
  SCAN_DEADLINE_MS: intFromEnv(18_000, 1_000, 40_000),
  /**
   * Hard cap on one scan request: when it passes, the route stops waiting and answers 504
   * TARGET_TIMEOUT. It does not cancel fetches already in flight; the engine's own
   * SCAN_DEADLINE_MS (which must be shorter) is what bounds that work.
   */
  SCAN_HARD_TIMEOUT_MS: intFromEnv(45_000, 1_000, 58_000),

  /**
   * Scans one IP may run per day (SCAN_IP_DAILY_LIMIT, or the older name SCAN_DAILY_LIMIT; the
   * value is resolved in validateScannerEnv), and requests (including refused ones) per IP per day.
   */
  SCAN_IP_DAILY_LIMIT: capFromEnv('SCAN_IP_DAILY_LIMIT', DEFAULT_SCAN_DAILY_LIMIT),
  SCAN_DAILY_LIMIT: capFromEnv('SCAN_DAILY_LIMIT', DEFAULT_SCAN_DAILY_LIMIT),
  SCAN_DAILY_REQUEST_CEILING: intFromEnv(60),
  /** Scans per day for a whole IPv4 /24 or IPv6 /48 (several clients behind one network). */
  SCAN_DAILY_LIMIT_WIDE: intFromEnv(100),
  /** Scans the whole service runs per UTC day. */
  SCAN_GLOBAL_DAILY_CAP: capFromEnv('SCAN_GLOBAL_DAILY_CAP', DEFAULT_SCAN_GLOBAL_DAILY_CAP),
  /** Live (non-cached) scans of one target host per UTC day. The example targets are exempt. */
  SCAN_TARGET_DAILY_CAP: capFromEnv('SCAN_TARGET_DAILY_CAP', DEFAULT_SCAN_TARGET_DAILY_CAP),

  /** Secret that keys the HMAC of the client address. The address itself is never stored. */
  QUOTA_HMAC_KEY: z.string().min(48, 'must be at least 48 characters'),

  /** Database call limits. The first call after idle may wake the database, so it gets longer. */
  DB_FIRST_CALL_TIMEOUT_MS: intFromEnv(10_000, 1_000, 30_000),
  DB_CALL_TIMEOUT_MS: intFromEnv(5_000, 500, 30_000),
  /** How long a scan report of a site is served again without spending a scan. */
  SCAN_CACHE_TTL_SEC: intFromEnv(600, 1, 86_400),
  /** Per-instance burst limiter in front of the database: at most MAX requests per WINDOW seconds per key. */
  SCAN_BURST_MAX: intFromEnv(6, 1, 1000),
  SCAN_BURST_WINDOW_SEC: intFromEnv(10, 1, 3600),

  /** Scans one server instance runs at the same time; beyond it a request gets 503 SCANNER_BUSY. */
  SCAN_MAX_INFLIGHT: intFromEnv(8, 1, 1_000),
});

export type ScannerEnv = z.infer<typeof scannerEnvSchema>;

/**
 * Validate the scanner's settings.
 * @throws Error listing every problem (never calls process.exit)
 */
export function validateScannerEnv(env: NodeJS.ProcessEnv = process.env): ScannerEnv {
  const result = scannerEnvSchema.safeParse(env);
  if (!result.success) {
    const errors = result.error.issues
      .map((i) => `  - ${i.path.join('.')}: ${i.message}`)
      .join('\n');
    throw new Error(`Scanner environment validation failed:\n${errors}`);
  }
  if (result.data.SCAN_HARD_TIMEOUT_MS <= result.data.SCAN_DEADLINE_MS) {
    throw new Error(
      'Scanner environment validation failed:\n  - SCAN_HARD_TIMEOUT_MS: must be greater than SCAN_DEADLINE_MS',
    );
  }
  // Never fatal: invalid denylist entries are dropped with a warning.
  if (env === process.env) loadScannerDenylist();
  // SCAN_IP_DAILY_LIMIT wins when usable; the older SCAN_DAILY_LIMIT is the fallback.
  result.data.SCAN_DAILY_LIMIT = scanDailyLimitFromEnv(
    env.SCAN_IP_DAILY_LIMIT,
    env.SCAN_DAILY_LIMIT,
  );
  return result.data;
}

/** Typed scanner settings, re-validated on every call (cheap; keeps tests that change process.env honest). */
export function getScannerEnv(): ScannerEnv {
  return validateScannerEnv();
}

/**
 * The bearer token for POST /api/maintenance, validated here and nowhere else: a missing or weak
 * token closes that endpoint only and never affects scans. Returns undefined when it is not usable.
 */
export function getMaintenanceToken(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const token = env.MAINTENANCE_TOKEN;
  return typeof token === 'string' && token.length >= 48 ? token : undefined;
}
