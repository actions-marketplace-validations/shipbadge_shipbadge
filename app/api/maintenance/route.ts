import { createHash, timingSafeEqual } from 'node:crypto';
import { getScannerEnv } from '../../../lib/server/env';
import { DbUnavailableError, getScanDb } from '../../../lib/server/db';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const NO_STORE = { 'Cache-Control': 'no-store' };

/** Constant-time comparison of two strings of any length (both are hashed to a fixed size first). */
export function tokensMatch(given: string, expected: string): boolean {
  const a = createHash('sha256').update(given).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

function unauthorized(): Response {
  return Response.json(
    { success: false, error: 'Unauthorized.' },
    { status: 401, headers: { ...NO_STORE, 'WWW-Authenticate': 'Bearer' } },
  );
}

/**
 * Purge old rows and keep the backend awake (called daily by the keep-alive workflow).
 * Bearer MAINTENANCE_TOKEN; any other request is a 401. Never cached.
 */
export async function POST(request: Request): Promise<Response> {
  let token: string | undefined;
  try {
    token = getScannerEnv().MAINTENANCE_TOKEN;
  } catch {
    return Response.json(
      { success: false, error: 'Misconfigured.' },
      { status: 500, headers: NO_STORE },
    );
  }
  const header = request.headers.get('authorization') ?? '';
  const match = /^Bearer (.+)$/.exec(header);
  // With no token configured the endpoint is closed: always 401.
  if (!match || !token || !tokensMatch(match[1], token)) return unauthorized();

  try {
    const counts = await getScanDb().maintenance();
    return Response.json({ success: true, purged: counts }, { headers: NO_STORE });
  } catch (error) {
    console.error(
      '[maintenance] failed:',
      error instanceof DbUnavailableError ? error.message : 'unknown',
    );
    return Response.json(
      { success: false, error: 'Database unavailable.' },
      { status: 503, headers: NO_STORE },
    );
  }
}

export function GET(): Response {
  return Response.json(
    { success: false, error: 'Method not allowed.' },
    { status: 405, headers: { ...NO_STORE, Allow: 'POST' } },
  );
}
