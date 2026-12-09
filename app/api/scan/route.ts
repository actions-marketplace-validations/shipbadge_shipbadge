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

/** A scan request is a tiny JSON object; anything bigger is refused before it is parsed. */
export const MAX_BODY_BYTES = 4096;
/** Longest URL string accepted (matches the normaliser's limit). */
export const MAX_URL_LENGTH = 2048;
const BUSY_RETRY_AFTER_SECONDS = '5';

/** Scans running on this server instance right now. */
let inFlight = 0;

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

  let host = 'none';
  let outcome: { status: number; code: string; response: Response };

  try {
    outcome = await handle(request, (h) => {
      host = h;
    });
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
    host,
    status: outcome.status,
    code: outcome.code,
    durationMs: Date.now() - started,
    cpuMs: Math.round((cpu.user + cpu.system) / 1000),
  });
  return outcome.response;
}

/**
 * Read the request body as text, refusing more than `maxBytes`. The stream is cancelled at the cap,
 * so a missing or false Content-Length cannot make us buffer a large body. Returns null when over.
 */
async function readCappedBody(request: Request, maxBytes: number): Promise<string | null> {
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return '';
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function handle(
  request: Request,
  setHost: (host: string) => void,
): Promise<{ status: number; code: string; response: Response }> {
  const env = getScannerEnv();

  // 0. Cheap guards before anything is parsed or any quota is spent.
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

  // 2. Capacity, then quota. A busy instance answers before any quota is spent.
  if (inFlight >= env.SCAN_MAX_INFLIGHT) {
    console.warn(JSON.stringify({ event: 'scan_busy', inFlight, max: env.SCAN_MAX_INFLIGHT }));
    return scanError(503, BUSY_MESSAGE, 'SCANNER_BUSY', {
      'Retry-After': BUSY_RETRY_AFTER_SECONDS,
    });
  }
  const decision = beginScan(clientQuotaKey(request.headers), {
    dailyLimit: env.SCAN_DAILY_LIMIT,
    requestCeiling: env.SCAN_DAILY_REQUEST_CEILING,
    globalCap: env.SCAN_GLOBAL_DAILY_CAP,
  });
  if (!decision.ok) {
    const retryAfter = String(decision.retryAfterSeconds);
    if (decision.reason === 'GLOBAL_CAP' || decision.reason === 'TABLE_FULL') {
      return scanError(503, BUSY_MESSAGE, 'SCANNER_BUSY', { 'Retry-After': retryAfter });
    }
    return scanError(429, QUOTA_MESSAGE, 'RATE_LIMITED', { 'Retry-After': retryAfter });
  }
  const ticket: QuotaTicket = decision.ticket;

  if (!parsed.success) {
    refundScan(ticket);
    return scanError(400, SCAN_URL_HINT, 'INVALID_URL');
  }
  const { url } = parsed.data;
  setHost(targetHostname(url));

  inFlight += 1;
  try {
    return await scanTarget(url, ticket, env);
  } finally {
    inFlight -= 1;
  }
}

async function scanTarget(
  url: string,
  ticket: QuotaTicket,
  env: ReturnType<typeof getScannerEnv>,
): Promise<{ status: number; code: string; response: Response }> {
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
