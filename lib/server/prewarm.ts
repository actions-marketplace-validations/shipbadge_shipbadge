import 'server-only';
import { runExposureScan } from '../scanner/engine';
import { assertPublicHttpUrl, validateScanTarget } from '../scanner/ssrf';
import { EXAMPLE_SCAN_URLS, scanCacheKey } from '../exampleTargets';
import { getScanDb, type ScanDb } from './db';
import { getScannerEnv, type ScannerEnv } from './env';
import { hmacQuotaKey } from './quotaKey';

/**
 * Fresh quick scans of the example sites, stored in the report cache through the normal
 * scan_begin / scan_finish path, so a click on an example chip is a free cache hit.
 *
 * The scans run under their own synthetic quota identity (an HMAC no client address can produce),
 * so no visitor's daily scans are spent. They do count toward the service-wide daily cap, and the
 * cap is respected: when it is reached the example is skipped. The engine is the same one the scan
 * route uses, so robots.txt and every SSRF guard apply unchanged.
 */

const PREWARM_IDENTITY = 'maintenance|example-prewarm';
/**
 * The synthetic identity's own daily cap: three full runs of the four examples. Repeated calls to
 * the maintenance endpoint therefore cannot keep spending the service-wide scans.
 */
const PREWARM_DAILY_LIMIT = 12;
const PREWARM_REQUEST_CEILING = 1000;
/**
 * The whole maintenance request (purge and prewarm) must answer within this, counted from the
 * request start, so it stays under the caller's 60 s limit even when the purge was slow.
 */
export const MAINTENANCE_BUDGET_MS = 50_000;
/** Below this much time left there is no point starting a scan. */
const MIN_PREWARM_MS = 5_000;

export interface PrewarmResult {
  host: string;
  /** cached: stored for visitors; skipped: not run (cap or already running); failed: no report. */
  outcome: 'cached' | 'skipped' | 'failed';
  code: string;
}

async function prewarmOne(
  url: string,
  env: ScannerEnv,
  db: ScanDb,
  keys: { ipKey: string; wideKey: string },
): Promise<PrewarmResult> {
  const target = assertPublicHttpUrl(url);
  const host = target.hostname.toLowerCase();
  const cacheKey = scanCacheKey(target);
  if (!cacheKey) return { host, outcome: 'failed', code: 'NOT_CACHEABLE' };

  const started = Date.now();
  const cpuStart = process.cpuUsage();
  // cacheTtlSec 0: always scan fresh, never answer from the cache we are about to refresh.
  const begin = await db.begin({
    ...keys,
    wideLimit: PREWARM_DAILY_LIMIT,
    host: cacheKey,
    mode: 'quick',
    dailyLimit: PREWARM_DAILY_LIMIT,
    requestCeiling: PREWARM_REQUEST_CEILING,
    globalCap: env.SCAN_GLOBAL_DAILY_CAP,
    cacheTtlSec: 0,
  });
  if (begin.decision !== 'allowed' || !begin.scanId) {
    return { host, outcome: 'skipped', code: begin.decision.toUpperCase() };
  }
  const scanId = begin.scanId;
  const finish = (
    status: number,
    code: string,
    report: unknown,
    score: number | null,
    ai: number | null,
  ) => {
    const cpu = process.cpuUsage(cpuStart);
    return db.finish({
      scanId,
      status,
      code,
      durationMs: Date.now() - started,
      cpuMs: Math.round((cpu.user + cpu.system) / 1000),
      score,
      aiScore: ai,
      refund: false,
      report,
    });
  };

  try {
    await validateScanTarget(url);
    const report = await runExposureScan(url, { mode: 'quick', deadlineMs: env.SCAN_DEADLINE_MS });
    await finish(200, 'OK', report, report.summary.score, report.aiReadiness?.score ?? null);
    return { host, outcome: 'cached', code: 'OK' };
  } catch (error) {
    const code = error instanceof Error ? error.name : 'SCAN_FAILED';
    await finish(500, 'PREWARM_FAILED', null, null, null).catch(() => undefined);
    return { host, outcome: 'failed', code };
  }
}

/** Scan every example site and store the reports. Never throws; the result lists each outcome. */
export async function prewarmExamples(
  env: ScannerEnv = getScannerEnv(),
  db: ScanDb = getScanDb(),
  opts: { requestStartedAt?: number; totalBudgetMs?: number } = {},
): Promise<PrewarmResult[]> {
  const { requestStartedAt = Date.now(), totalBudgetMs = MAINTENANCE_BUDGET_MS } = opts;
  const remainingMs = totalBudgetMs - (Date.now() - requestStartedAt);
  if (remainingMs < MIN_PREWARM_MS) {
    return EXAMPLE_SCAN_URLS.map((url) => ({
      host: new URL(url).hostname,
      outcome: 'skipped' as const,
      code: 'NO_TIME',
    }));
  }
  const keys = {
    ipKey: hmacQuotaKey(env.QUOTA_HMAC_KEY, PREWARM_IDENTITY),
    wideKey: hmacQuotaKey(env.QUOTA_HMAC_KEY, `wide|${PREWARM_IDENTITY}`),
  };
  const budgetMs = Math.min(remainingMs, env.SCAN_HARD_TIMEOUT_MS);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<'timeout'>((resolve) => {
    timer = setTimeout(() => resolve('timeout'), budgetMs);
  });

  const runs = EXAMPLE_SCAN_URLS.map((url) =>
    prewarmOne(url, env, db, keys).catch((error): PrewarmResult => ({
      host: new URL(url).hostname,
      outcome: 'failed',
      code: error instanceof Error ? error.name : 'ERROR',
    })),
  );
  try {
    const all = Promise.all(runs);
    const first = await Promise.race([all, timedOut]);
    if (first !== 'timeout') return first;
    // Out of time: report what already finished and mark the rest.
    const settled = await Promise.all(
      runs.map((r, i) =>
        Promise.race([
          r,
          Promise.resolve<PrewarmResult>({
            host: new URL(EXAMPLE_SCAN_URLS[i]).hostname,
            outcome: 'failed',
            code: 'TIMEOUT',
          }),
        ]),
      ),
    );
    return settled;
  } finally {
    clearTimeout(timer);
  }
}
