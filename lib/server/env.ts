import 'server-only';
import { z } from 'zod';
import { loadScannerDenylist } from '../scanner/denylist';

/** Positive integer from a string env var; empty or missing falls back to the default. */
const intFromEnv = (fallback: number, min = 1, max = 1_000_000) =>
  z
    .string()
    .trim()
    .optional()
    .transform((v) => (v === undefined || v === '' ? fallback : Number(v)))
    .pipe(z.number().int().min(min).max(max));

/** Scanner settings only: nothing here belongs to payments or any marketplace. */
export const scannerEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).optional().default('development'),

  /** Optional opt-out list: comma-separated hostnames / suffixes the scanner refuses to touch. */
  SCANNER_DENYLIST: z.string().max(10_000).optional(),

  /** Whole-scan time budget for the engine. */
  SCAN_DEADLINE_MS: intFromEnv(18_000, 1_000, 40_000),
  /** Hard cap on one scan request, enforced by an AbortController in the route. */
  SCAN_HARD_TIMEOUT_MS: intFromEnv(45_000, 1_000, 58_000),

  /** Scans one IP may run per day, and requests (including refused ones) per IP per day. */
  SCAN_DAILY_LIMIT: intFromEnv(3),
  SCAN_DAILY_REQUEST_CEILING: intFromEnv(30),
  /** Scans the whole service runs per UTC day. */
  SCAN_GLOBAL_DAILY_CAP: intFromEnv(300),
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
  // Never fatal: invalid denylist entries are dropped with a warning.
  if (env === process.env) loadScannerDenylist();
  return result.data;
}

/** Typed scanner settings, re-validated on every call (cheap; keeps tests that change process.env honest). */
export function getScannerEnv(): ScannerEnv {
  return validateScannerEnv();
}
