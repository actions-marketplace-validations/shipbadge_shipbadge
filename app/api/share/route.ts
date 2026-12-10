import { randomBytes } from 'node:crypto';
import { getScannerEnv } from '../../../lib/server/env';
import {
  getShareLimits,
  SHARE_MAX_REPORT_AGE_SEC,
  SHARE_TTL_DAYS,
} from '../../../lib/server/shareConfig';
import { isJsonRequest, isSameOriginRequest } from '../../../lib/server/sameOrigin';
import { quotaKeysForRequest } from '../../../lib/server/quotaKey';
import { allowBurst } from '../../../lib/server/burst';
import { DbUnavailableError, getScanDb } from '../../../lib/server/db';
import { getShareKey, verifyShareToken } from '../../../lib/server/shareToken';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** The body is `{"shareToken": "..."}`; anything bigger is refused. */
export const MAX_SHARE_BODY_BYTES = 1024;

const NO_STORE = { 'Cache-Control': 'no-store' };

function fail(
  status: number,
  error: string,
  code: string,
  headers: Record<string, string> = {},
): Response {
  return Response.json(
    { success: false, error, code },
    { status, headers: { ...NO_STORE, ...headers } },
  );
}

/** Read at most `maxBytes` of the body; null when it is longer. */
async function readCapped(request: Request, maxBytes: number): Promise<string | null> {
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

/**
 * Create a public share link for a report this service produced.
 *
 * The only input is the `shareToken` a scan response carried: a signed handle that names a site
 * whose report is in the server's own cache. The report that is stored is copied from that cache
 * inside the database; no report body is ever accepted from the client. Sharing is opt-in: nothing
 * is made public until this endpoint is called. Without SHARE_HMAC_KEY sharing is off.
 */
export async function POST(request: Request): Promise<Response> {
  try {
    return await handle(request);
  } catch (error) {
    console.error(
      '[share] unexpected failure:',
      error instanceof Error ? error.message : 'unknown',
    );
    return fail(500, 'Could not create the link. Please try again.', 'SHARE_FAILED');
  }
}

async function handle(request: Request): Promise<Response> {
  if (!getShareKey()) {
    return fail(503, 'Sharing is not available right now.', 'SHARING_OFF');
  }
  // A page on another site must not be able to make this endpoint act for a visitor, and a plain
  // form post (text/plain, urlencoded, multipart) is not a JSON API call.
  if (!isSameOriginRequest(request)) {
    return fail(403, 'Cross-site requests are not allowed.', 'FORBIDDEN_ORIGIN');
  }
  if (!isJsonRequest(request)) {
    return fail(415, 'Send the request as application/json.', 'UNSUPPORTED_MEDIA_TYPE');
  }
  const env = getScannerEnv();

  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > MAX_SHARE_BODY_BYTES) {
    return fail(413, 'Request body too large.', 'PAYLOAD_TOO_LARGE');
  }
  const text = await readCapped(request, MAX_SHARE_BODY_BYTES);
  if (text === null) return fail(413, 'Request body too large.', 'PAYLOAD_TOO_LARGE');

  const keys = quotaKeysForRequest(env.QUOTA_HMAC_KEY, request.headers);
  if (!keys) return fail(503, 'Sharing is not available right now.', 'SHARING_OFF');

  if (!allowBurst(`share|${keys.ipKey}`, env.SCAN_BURST_MAX, env.SCAN_BURST_WINDOW_SEC)) {
    return fail(429, 'Too many requests. Wait a few seconds and try again.', 'RATE_LIMITED_BURST', {
      'Retry-After': String(env.SCAN_BURST_WINDOW_SEC),
    });
  }

  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = null;
  }
  const verdict = verifyShareToken((body as { shareToken?: unknown } | null)?.shareToken);
  if (!verdict.ok) {
    return verdict.reason === 'expired'
      ? fail(410, 'This result is too old to share. Scan again to get a new one.', 'SHARE_EXPIRED')
      : fail(400, 'Not a valid share request.', 'INVALID_SHARE');
  }

  try {
    const limits = getShareLimits();
    const result = await getScanDb().shareCreate({
      id: randomBytes(16).toString('base64url'),
      ipKey: keys.ipKey,
      wideKey: keys.wideKey,
      host: verdict.claims.h,
      scanId: verdict.claims.sid,
      clientCap: limits.client,
      wideCap: limits.wide,
      globalCap: limits.global,
      ttlDays: SHARE_TTL_DAYS,
      maxAgeSec: SHARE_MAX_REPORT_AGE_SEC,
    });
    switch (result.decision) {
      case 'created':
        return Response.json(
          { success: true, id: result.id, path: `/r/${result.id}`, expiresAt: result.expiresAt },
          { status: 201, headers: NO_STORE },
        );
      case 'not_found':
        return fail(
          410,
          'This result is no longer available to share. Scan again to get a new one.',
          'SHARE_EXPIRED',
        );
      case 'replaced':
        return fail(
          410,
          'This result was replaced by a newer scan, please rescan.',
          'SHARE_REPLACED',
        );
      case 'daily_limit':
        return fail(429, 'Share link limit reached. Try again tomorrow.', 'SHARE_LIMIT', {
          'Retry-After': String(Math.max(1, result.retryAfter)),
        });
    }
  } catch (error) {
    if (!(error instanceof DbUnavailableError)) throw error;
    console.error('[share] database unavailable:', error.message);
    return fail(503, 'Sharing is temporarily unavailable. Try again in a moment.', 'SHARE_BUSY', {
      'Retry-After': '5',
    });
  }
}

export function GET(): Response {
  return fail(405, 'Method not allowed.', 'METHOD_NOT_ALLOWED', { Allow: 'POST' });
}
