import { scanRequestBodySchema, SCAN_URL_HINT } from '../../../lib/scanner/scanUrl';
import { runExposureScan, SsrfBlockedError } from '../../../lib/scanner/engine';
import { ScanFetchError } from '../../../lib/scanner/fetchErrors';
import {
  DNS_NOT_FOUND_MESSAGE,
  DnsNotFoundError,
  TargetDenylistedError,
  validateScanTarget,
} from '../../../lib/scanner/ssrf';
import { getScannerEnv } from '../../../lib/server/env';
import { clientQuotaKey } from '../../../lib/server/clientIp';
import { beginScan, refundScan, type QuotaTicket } from '../../../lib/server/quota';
import { logScanRequest, targetHostname } from '../../../lib/server/scanTrail';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

const QUOTA_MESSAGE = 'Free scan limit reached. Try again tomorrow.';
const BUSY_MESSAGE = 'The scanner is busy right now. Please try again later.';

/** Stable JSON error for the scan route: never includes stack traces or internal context. */
function scanError(status: number, error: string, code: string, headers?: Record<string, string>) {
  return {
    status,
    code,
    response: Response.json({ success: false, error, code }, { status, headers }),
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

function hardTimeout(ms: number): {
  promise: Promise<never>;
  cancel: () => void;
  signal: AbortSignal;
} {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  const promise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new ScanFetchError(
        504,
        'TARGET_TIMEOUT',
        'The site took too long to respond. Try again later.',
      );
      controller.abort(err);
      reject(err);
    }, ms);
  });
  promise.catch(() => undefined);
  return { promise, cancel: () => clearTimeout(timer), signal: controller.signal };
}

export async function POST(request: Request): Promise<Response> {
  const started = Date.now();
  const cpuStart = process.cpuUsage();
  const env = getScannerEnv();

  let host = 'none';
  let outcome: { status: number; code: string; response: Response };

  try {
    outcome = await handle(request, env, (h) => {
      host = h;
    });
  } catch (error) {
    // Detail stays in the server log; the caller only sees a generic message.
    console.error(
      '[scan] unexpected scan failure:',
      error instanceof Error ? error.message : 'unknown',
    );
    outcome = scanError(500, 'The scan failed unexpectedly. Please try again.', 'SCAN_FAILED');
  }

  const cpu = process.cpuUsage(cpuStart);
  logScanRequest({
    mode: 'free',
    host,
    status: outcome.status,
    code: outcome.code,
    durationMs: Date.now() - started,
    cpuMs: Math.round((cpu.user + cpu.system) / 1000),
  });
  return outcome.response;
}

async function handle(
  request: Request,
  env: ReturnType<typeof getScannerEnv>,
  setHost: (host: string) => void,
): Promise<{ status: number; code: string; response: Response }> {
  // 1. zod validation. A bad body is refused before anything else is spent.
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    body = {};
  }
  const rawUrl = (body as { url?: unknown } | null)?.url;
  setHost(targetHostname(rawUrl));
  const parsed = scanRequestBodySchema.safeParse(body ?? {});

  // 2. Quota. Every request counts toward the per-IP ceiling, even a malformed one.
  const decision = beginScan(clientQuotaKey(request.headers), {
    dailyLimit: env.SCAN_DAILY_LIMIT,
    requestCeiling: env.SCAN_DAILY_REQUEST_CEILING,
    globalCap: env.SCAN_GLOBAL_DAILY_CAP,
  });
  if (!decision.ok) {
    const retryAfter = String(decision.retryAfterSeconds);
    if (decision.reason === 'GLOBAL_CAP') {
      return scanError(503, BUSY_MESSAGE, 'SCANNER_BUSY', { 'Retry-After': retryAfter });
    }
    const out = scanError(429, QUOTA_MESSAGE, 'RATE_LIMITED', { 'Retry-After': retryAfter });
    return out;
  }
  const ticket: QuotaTicket = decision.ticket;

  if (!parsed.success) {
    refundScan(ticket);
    return scanError(400, SCAN_URL_HINT, 'INVALID_URL');
  }
  const { url } = parsed.data;
  setHost(targetHostname(url));

  // 3. Validate the target. Rejected before any fetch: the quota slot is refunded.
  try {
    await validateScanTarget(url);
  } catch (error) {
    const rejection = targetRejection(error);
    if (rejection) {
      refundScan(ticket);
      return rejection;
    }
    throw error;
  }

  // 4. Scan, bounded by the engine's deadline and a hard timeout.
  const hard = hardTimeout(env.SCAN_HARD_TIMEOUT_MS);
  try {
    const report = await Promise.race([
      runExposureScan(url, { mode: 'quick', deadlineMs: env.SCAN_DEADLINE_MS }),
      hard.promise,
    ]);
    return { status: 200, code: 'OK', response: Response.json({ success: true, report }) };
  } catch (error) {
    // DNS_NOT_FOUND / SSRF_BLOCKED (a redirect to a private address, or robots.txt) first. The
    // scanner already sent requests by now, so these do not refund the slot.
    const rejection = targetRejection(error);
    if (rejection) return rejection;
    if (error instanceof ScanFetchError) {
      return scanError(error.statusCode, error.message, error.code);
    }
    throw error;
  } finally {
    hard.cancel();
  }
}
