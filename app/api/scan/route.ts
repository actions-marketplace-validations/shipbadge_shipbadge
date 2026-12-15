import { scanRequestBodySchema, SCAN_URL_HINT } from '../../../lib/scanner/scanUrl';
import { runExposureScan, SsrfBlockedError } from '../../../lib/scanner/engine';
import { ScanFetchError } from '../../../lib/scanner/fetchErrors';
import {
  DNS_NOT_FOUND_MESSAGE,
  DnsNotFoundError,
  TargetDenylistedError,
  assertPublicHttpUrl,
  validateScanTarget,
} from '../../../lib/scanner/ssrf';
import { getScannerEnv } from '../../../lib/server/env';
import { quotaKeysForRequest } from '../../../lib/server/quotaKey';
import { forwardedHopCount } from '../../../lib/server/clientIp';
import { refusedReason, refusedSeconds, rememberRefusal } from '../../../lib/server/refusal';
import { allowBurst } from '../../../lib/server/burst';
import { checkJsonPost, GUARD_MESSAGES } from '../../../lib/server/requestGuard';
import { DbUnavailableError, getScanDb, type FinishArgs } from '../../../lib/server/db';
import { readCappedBody } from '../../../lib/server/body';
import { logScanRequest, targetHostname } from '../../../lib/server/scanTrail';
import { mintBadgeToken } from '../../../lib/server/badge';
import { mintShareToken } from '../../../lib/server/shareToken';
import {
  POPULAR_CACHE_TTL_SEC,
  STALE_MAX_AGE_SEC,
  cacheTtlSecFor,
  isExampleTarget,
  scanCacheKey,
} from '../../../lib/exampleTargets';
import { normalizeHostname } from '../../../lib/hostname';
import { badgeBlockers, type BadgeReportLike } from '../../../lib/badge/eligibility';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

/** A scan request is a tiny JSON object; anything bigger is refused before it is parsed. */
export const MAX_BODY_BYTES = 4096;
/** Longest URL string accepted (matches the normaliser's limit). */
export const MAX_URL_LENGTH = 2048;
const BUSY_RETRY_AFTER_SECONDS = '5';

/** Scans running on this server instance right now. */
let inFlight = 0;

const QUOTA_MESSAGE = 'Free scan limit reached. Try again tomorrow.';
const BURST_MESSAGE = 'Too many requests. Wait a few seconds and try again.';
const TARGET_LIMIT_MESSAGE =
  "This site has reached today's scan limit. Try again tomorrow, or scan one of the example sites.";
const BUSY_MESSAGE = 'The scanner is busy right now. Please try again later.';

/** Stable JSON error for the scan route: never includes stack traces or internal context. */
function scanError(
  status: number,
  error: string,
  code: string,
  headers?: Record<string, string>,
  reason?: string,
) {
  return {
    status,
    code,
    response: Response.json(
      { success: false, error, code, ...(reason ? { reason } : {}) },
      { status, headers },
    ),
  };
}

/** Map a target rejection to its response, or null when the error is something else. */
function targetRejection(error: unknown) {
  if (error instanceof TargetDenylistedError)
    return scanError(403, error.message, 'TARGET_DENYLISTED');
  if (error instanceof DnsNotFoundError)
    return scanError(400, DNS_NOT_FOUND_MESSAGE, 'DNS_NOT_FOUND');
  if (error instanceof SsrfBlockedError) return scanError(400, error.message, 'SSRF_BLOCKED');
  return null;
}

/**
 * A timer that rejects with TARGET_TIMEOUT after `ms`. It only stops the route from waiting; it does
 * not cancel fetches already in flight (the engine's own deadline bounds those).
 */
function hardTimeout(ms: number): { promise: Promise<never>; cancel: () => void } {
  let timer: ReturnType<typeof setTimeout>;
  const promise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(
        new ScanFetchError(
          504,
          'TARGET_TIMEOUT',
          'The site took too long to respond. Try again later.',
        ),
      );
    }, ms);
  });
  promise.catch(() => undefined);
  return { promise, cancel: () => clearTimeout(timer) };
}

export async function POST(request: Request): Promise<Response> {
  const started = Date.now();
  const cpuStart = process.cpuUsage();

  const trail: Trail = { host: 'none', addr: 'none' };
  let outcome: { status: number; code: string; response: Response };

  try {
    outcome = await handle(request, { started, cpuStart }, trail);
  } catch (error) {
    // Detail stays in the server log; the caller only sees a generic message. This also covers a
    // configuration error from getScannerEnv().
    console.error(
      '[scan] unexpected scan failure:',
      error instanceof Error ? error.message : 'unknown',
    );
    outcome = scanError(500, 'The scan failed unexpectedly. Please try again.', 'SCAN_FAILED');
  }

  const cpu = process.cpuUsage(cpuStart);
  logScanRequest({
    mode: 'free',
    host: trail.host,
    status: outcome.status,
    code: outcome.code,
    durationMs: Date.now() - started,
    cpuMs: Math.round((cpu.user + cpu.system) / 1000),
    addr: trail.addr,
    xffHops: forwardedHopCount(request.headers),
  });
  return outcome.response;
}

interface Timing {
  started: number;
  cpuStart: NodeJS.CpuUsage;
}

/** What the log line says about a request: the target hostname and where the client address came from. */
interface Trail {
  host: string;
  addr: 'viewer' | 'xff' | 'none';
}

type Outcome = { status: number; code: string; response: Response };

const cpuMsSince = (cpuStart: NodeJS.CpuUsage) => {
  const cpu = process.cpuUsage(cpuStart);
  return Math.round((cpu.user + cpu.system) / 1000);
};

/** A cached report always names the canonical home page, whatever URL it was asked for. */
function canonicalReport(report: unknown, target: URL): unknown {
  if (!report || typeof report !== 'object') return report;
  const r = report as { meta?: Record<string, unknown> };
  if (!r.meta || typeof r.meta !== 'object') return report;
  return {
    ...r,
    meta: { ...r.meta, targetUrl: `${target.protocol}//${target.hostname.toLowerCase()}/` },
  };
}

/**
 * A badge token when the report earned one (AI-ready and security both at least 80) and
 * BADGE_HMAC_KEY is set; undefined otherwise. Never throws: badges must not affect a scan.
 */
function badgeFor(report: unknown): { token: string; expiresAt: string } | undefined {
  try {
    const r = report as BadgeReportLike;
    // Home page over HTTPS, no cross-host redirect, both scores >= 80, no critical/high finding,
    // nothing skipped for time (lib/badge/eligibility.ts).
    if (badgeBlockers(r).length > 0) return undefined;
    return (
      mintBadgeToken(
        new URL(r.meta!.targetUrl!).hostname,
        r.summary!.score!,
        r.aiReadiness!.score!,
      ) ?? undefined
    );
  } catch {
    return undefined;
  }
}

/**
 * A signed share token for the cached report of this site, when the scan is cacheable and
 * SHARE_HMAC_KEY is set; undefined otherwise. Never throws: sharing must not affect a scan.
 */
function shareTokenFor(cacheKey: string | null, report: unknown): string | undefined {
  if (!cacheKey) return undefined;
  try {
    const meta = (report as { meta?: { scanId?: unknown; mode?: unknown } } | null)?.meta;
    return (
      mintShareToken(cacheKey, meta?.scanId, meta?.mode === 'deep' ? 'deep' : 'quick') ?? undefined
    );
  } catch {
    return undefined;
  }
}

async function handle(request: Request, timing: Timing, trail: Trail): Promise<Outcome> {
  const setHost = (host: string) => {
    trail.host = host;
  };
  const env = getScannerEnv();

  // 0. Cheap guards before anything is parsed or any quota is spent: same-origin and JSON only.
  const guard = checkJsonPost(request);
  if (guard) return scanError(guard.status, GUARD_MESSAGES[guard.code], guard.code);
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    return scanError(413, 'Request body too large.', 'PAYLOAD_TOO_LARGE');
  }
  const text = await readCappedBody(request, MAX_BODY_BYTES);
  if (text === null) return scanError(413, 'Request body too large.', 'PAYLOAD_TOO_LARGE');

  // 1. zod validation. A bad body is refused before the target is touched.
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = {};
  }
  const rawUrl = (body as { url?: unknown } | null)?.url;
  if (typeof rawUrl === 'string' && rawUrl.length > MAX_URL_LENGTH) {
    return scanError(400, SCAN_URL_HINT, 'INVALID_URL');
  }
  setHost(targetHostname(rawUrl));
  const parsed = scanRequestBodySchema.safeParse(body ?? {});

  // 2. Capacity of this instance. A busy instance answers before any database call.
  if (inFlight >= env.SCAN_MAX_INFLIGHT) {
    console.warn(JSON.stringify({ event: 'scan_busy', inFlight, max: env.SCAN_MAX_INFLIGHT }));
    return scanError(
      503,
      BUSY_MESSAGE,
      'SCANNER_BUSY',
      { 'Retry-After': BUSY_RETRY_AFTER_SECONDS },
      'busy',
    );
  }

  // 3. Who is asking. With no usable client address the request is refused: sharing one bucket
  //    would let a single user exhaust it for everybody, and keying on an internal hop's address
  //    would give every request a fresh allowance.
  const keys = quotaKeysForRequest(env.QUOTA_HMAC_KEY, request.headers);
  if (keys) trail.addr = keys.source;
  if (!keys) {
    console.warn(JSON.stringify({ event: 'scan_no_client_address' }));
    return scanError(
      503,
      BUSY_MESSAGE,
      'SCANNER_BUSY',
      { 'Retry-After': BUSY_RETRY_AFTER_SECONDS },
      'busy',
    );
  }
  const { ipKey, wideKey } = keys;

  // 3c. Burst limiter in front of the database (per instance, in memory).
  if (!allowBurst(ipKey, env.SCAN_BURST_MAX, env.SCAN_BURST_WINDOW_SEC)) {
    return scanError(429, BURST_MESSAGE, 'RATE_LIMITED_BURST', {
      'Retry-After': String(env.SCAN_BURST_WINDOW_SEC),
    });
  }

  // 4. Requests that cannot be a scan target never reach the database: a malformed body, and a
  //    URL the SSRF guard refuses on its face (blocked host or IP literal, bad scheme, denylist).
  //    The burst limiter above is what bounds these.
  if (!parsed.success) return scanError(400, SCAN_URL_HINT, 'INVALID_URL');
  const { url } = parsed.data;
  setHost(targetHostname(url));
  let target: URL;
  try {
    target = assertPublicHttpUrl(url);
  } catch (error) {
    const rejection = targetRejection(error);
    if (rejection) return rejection;
    throw error;
  }

  // 4b. A key the database already refused for the day stays refused without a database call.
  //     The one exception: after a remembered DAILY LIMIT, a cacheable target still reaches the
  //     database, because a cached report is free and a capped target still gets its stored report
  //     (the database decides). Those requests stay bounded by the burst limiter above. A
  //     remembered request ceiling (per client: IPv4 address or IPv6 /64) is refused by the
  //     database before it ever looks at the cache, so it stays blocked in memory for every target.
  const cacheKey = scanCacheKey(target);
  const cacheable = cacheKey !== null;
  const stillRefused = refusedSeconds(ipKey);
  if (stillRefused > 0 && !(cacheable && refusedReason(ipKey) === 'daily_limit')) {
    return scanError(429, QUOTA_MESSAGE, 'RATE_LIMITED', { 'Retry-After': String(stillRefused) });
  }

  inFlight += 1;
  try {
    // 5. Quota, in Postgres. Any database failure fails closed.
    let begin;
    try {
      begin = await getScanDb().begin({
        ipKey,
        wideKey,
        wideLimit: env.SCAN_DAILY_LIMIT_WIDE,
        host: cacheKey ?? normalizeHostname(target.hostname),
        mode: 'quick',
        dailyLimit: env.SCAN_DAILY_LIMIT,
        requestCeiling: env.SCAN_DAILY_REQUEST_CEILING,
        globalCap: env.SCAN_GLOBAL_DAILY_CAP,
        cacheTtlSec: cacheable ? cacheTtlSecFor(target, env.SCAN_CACHE_TTL_SEC) : 0,
        targetCap: env.SCAN_TARGET_DAILY_CAP,
        // Only the pre-warmed cacheable pages are exempt; another path or port on those hosts is capped.
        targetExempt: cacheable && isExampleTarget(target),
        popularTtlSec: cacheable ? POPULAR_CACHE_TTL_SEC : 0,
        // A capped home page can still be answered with its last stored report.
        staleMaxSec: cacheable ? STALE_MAX_AGE_SEC : 0,
      });
    } catch (error) {
      if (!(error instanceof DbUnavailableError)) throw error;
      console.error('[scan] quota database unavailable:', error.message);
      return scanError(
        503,
        BUSY_MESSAGE,
        'SCANNER_BUSY',
        { 'Retry-After': BUSY_RETRY_AFTER_SECONDS },
        'unavailable',
      );
    }

    releaseAbandonedSometimes();
    const retryAfter = String(Math.max(1, begin.retryAfter));
    switch (begin.decision) {
      case 'request_ceiling':
      case 'daily_limit':
        rememberRefusal(ipKey, begin.retryAfter, Date.now(), begin.decision);
        return scanError(429, QUOTA_MESSAGE, 'RATE_LIMITED', { 'Retry-After': retryAfter });
      case 'global_cap':
        // The whole service reached today's live-scan capacity (cache hits still work).
        return scanError(
          503,
          BUSY_MESSAGE,
          'SCANNER_BUSY',
          { 'Retry-After': retryAfter },
          'daily_capacity',
        );
      case 'target_cap':
        // Nothing was spent for this requester. A stored report (inside the 2-day retention) is
        // served, marked stale; with none, a 429 that says when the day resets.
        if (begin.report) {
          const report = canonicalReport(begin.report, target);
          return {
            status: 200,
            code: 'TARGET_CAPPED_STALE',
            response: Response.json({
              success: true,
              report,
              cached: true,
              cachedAt: begin.cachedAt,
              stale: true,
              // No badge on a stale answer: a badge speaks for a scan made now.
              shareToken: shareTokenFor(cacheKey, begin.report),
            }),
          };
        }
        return scanError(429, TARGET_LIMIT_MESSAGE, 'TARGET_LIMIT', { 'Retry-After': retryAfter });
      case 'cache_hit':
        return {
          status: 200,
          code: 'CACHE_HIT',
          response: Response.json({
            success: true,
            report: canonicalReport(begin.report, target),
            cached: true,
            cachedAt: begin.cachedAt,
            badge: badgeFor(canonicalReport(begin.report, target)),
            shareToken: shareTokenFor(cacheKey, begin.report),
          }),
        };
      case 'allowed':
        return await scanTarget(url, begin.scanId as string, cacheKey, env, timing);
    }
  } finally {
    inFlight -= 1;
  }
}

/** Record the outcome. Best effort: a failed write is logged and never changes the answer. */
/** How often a request also frees one abandoned scan (the scan_begin call used to do it itself). */
const RELEASE_ABANDONED_PROBABILITY = 0.02;
/** One trigger frees up to this many abandoned scans, so a backlog drains faster than one per ~50 requests. */
const MAX_RELEASES_PER_TRIGGER = 5;

/**
 * About 2% of requests free ONE abandoned in-flight scan (a crashed instance, or a finish that
 * never reached the database). It is its own database call and transaction, never part of
 * scan_begin, not awaited, and a failure is only logged: it can neither slow nor fail a scan.
 */
function releaseAbandonedSometimes(): void {
  if (Math.random() >= RELEASE_ABANDONED_PROBABILITY) return;
  const warn = (error: unknown) =>
    console.error(
      '[scan] release of an abandoned scan failed:',
      error instanceof Error ? error.message : 'unknown',
    );
  // Up to MAX_RELEASES_PER_TRIGGER calls in a row (each its own RPC), while one is still found.
  void (async () => {
    for (let i = 0; i < MAX_RELEASES_PER_TRIGGER; i++) {
      if (!(await getScanDb().releaseAbandoned())) return;
    }
  })().catch(warn);
}

async function finishSafe(
  args: Omit<FinishArgs, 'durationMs' | 'cpuMs'>,
  timing: Timing,
): Promise<boolean> {
  try {
    await getScanDb().finish({
      ...args,
      durationMs: Date.now() - timing.started,
      cpuMs: cpuMsSince(timing.cpuStart),
    });
    return true;
  } catch (error) {
    console.error(
      '[scan] could not record the scan outcome:',
      error instanceof Error ? error.message : 'unknown',
    );
    return false;
  }
}

async function scanTarget(
  url: string,
  scanId: string,
  cacheKey: string | null,
  env: ReturnType<typeof getScannerEnv>,
  timing: Timing,
): Promise<Outcome> {
  const cacheable = cacheKey !== null;
  const none = { score: null, aiScore: null, report: null } as const;

  // Validate the target (DNS included). Rejected before any fetch: the scan is refunded.
  try {
    await validateScanTarget(url);
  } catch (error) {
    const rejection = targetRejection(error);
    if (rejection) {
      await finishSafe(
        { scanId, status: rejection.status, code: rejection.code, refund: true, ...none },
        timing,
      );
      return rejection;
    }
    await finishSafe({ scanId, status: 500, code: 'SCAN_FAILED', refund: true, ...none }, timing);
    throw error;
  }

  // Scan, bounded by the engine's deadline and a hard timeout.
  const hard = hardTimeout(env.SCAN_HARD_TIMEOUT_MS);
  try {
    const report = await Promise.race([
      runExposureScan(url, { mode: 'quick', deadlineMs: env.SCAN_DEADLINE_MS }),
      hard.promise,
    ]);
    const recorded = await finishSafe(
      {
        scanId,
        status: 200,
        code: 'OK',
        refund: false,
        score: report.summary.score,
        aiScore: report.aiReadiness?.score ?? null,
        report: cacheable ? report : null,
      },
      timing,
    );
    return {
      status: 200,
      code: 'OK',
      response: Response.json({
        success: true,
        report,
        badge: badgeFor(report),
        // Only when the report was stored: a share copies it from the cache.
        shareToken: recorded ? shareTokenFor(cacheKey, report) : undefined,
      }),
    };
  } catch (error) {
    // DNS_NOT_FOUND / SSRF_BLOCKED (a redirect to a private address, or robots.txt) first. The
    // scanner already sent requests by now, so these do not refund the scan.
    const rejection = targetRejection(error);
    if (rejection) {
      await finishSafe(
        { scanId, status: rejection.status, code: rejection.code, refund: false, ...none },
        timing,
      );
      return rejection;
    }
    if (error instanceof ScanFetchError) {
      await finishSafe(
        { scanId, status: error.statusCode, code: error.code, refund: false, ...none },
        timing,
      );
      return scanError(error.statusCode, error.message, error.code);
    }
    await finishSafe({ scanId, status: 500, code: 'SCAN_FAILED', refund: false, ...none }, timing);
    throw error;
  } finally {
    hard.cancel();
  }
}
