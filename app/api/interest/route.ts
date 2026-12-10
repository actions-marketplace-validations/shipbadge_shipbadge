import { z } from 'zod';
import { getScannerEnv } from '../../../lib/server/env';
import { quotaKeysForRequest } from '../../../lib/server/quotaKey';
import { allowBurst } from '../../../lib/server/burst';
import { checkJsonPost, GUARD_MESSAGES } from '../../../lib/server/requestGuard';
import { DbUnavailableError, getScanDb } from '../../../lib/server/db';
import { readCappedBody } from '../../../lib/server/body';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** Anonymous "would your team use a team tier" clicks counted per UTC day, service-wide. */
const INTEREST_DAILY_CAP = 5000;
const MAX_BODY_BYTES = 256;

/** Body: nothing, `{}` (the same as "team"), `{"choice":"team"}` or `{"choice":"no"}`. */
const bodySchema = z.object({ choice: z.enum(['team', 'no']).optional() }).strict();

function error(status: number, message: string, code: string, headers?: Record<string, string>) {
  return Response.json({ success: false, error: message, code }, { status, headers });
}

/**
 * Count one answer to "would your team use a team tier" ("team" = yes, "no"). Only a daily
 * aggregate is stored. One answer per client per day, and 2 per network per day, are counted, using
 * the same pseudonymous keyed hashes the scan quota holds (flags on those rows, purged after a day);
 * nothing else about the request (address, user agent, referrer) is stored or logged.
 * Always 204 for an accepted request, counted or not, so the answer reveals nothing.
 */
export async function POST(request: Request): Promise<Response> {
  const guard = checkJsonPost(request);
  if (guard) return error(guard.status, GUARD_MESSAGES[guard.code], guard.code);

  const text = await readCappedBody(request, MAX_BODY_BYTES);
  if (text === null) return error(413, 'Request body too large.', 'PAYLOAD_TOO_LARGE');
  let body: unknown = {};
  if (text.trim() !== '') {
    try {
      body = JSON.parse(text);
    } catch {
      return error(400, 'Send {} or {"choice":"team"} or {"choice":"no"}.', 'INVALID_BODY');
    }
  }
  const parsed = bodySchema.safeParse(body);
  if (!parsed.success) {
    return error(400, 'Send {} or {"choice":"team"} or {"choice":"no"}.', 'INVALID_BODY');
  }

  try {
    const env = getScannerEnv();
    const keys = quotaKeysForRequest(env.QUOTA_HMAC_KEY, request.headers);
    // No usable client address: accepted but not counted (nothing to dedupe on).
    if (!keys) return new Response(null, { status: 204 });
    if (!allowBurst(`interest|${keys.ipKey}`, env.SCAN_BURST_MAX, env.SCAN_BURST_WINDOW_SEC)) {
      return error(
        429,
        'Too many requests. Wait a few seconds and try again.',
        'RATE_LIMITED_BURST',
        {
          'Retry-After': String(env.SCAN_BURST_WINDOW_SEC),
        },
      );
    }
    await getScanDb().interestCount(
      keys.ipKey,
      keys.wideKey,
      parsed.data.choice ?? 'team',
      INTEREST_DAILY_CAP,
    );
    return new Response(null, { status: 204 });
  } catch (e) {
    console.error('[interest] failed:', e instanceof DbUnavailableError ? e.message : 'unexpected');
    return error(503, 'Could not count that right now. Please try again later.', 'UNAVAILABLE');
  }
}
