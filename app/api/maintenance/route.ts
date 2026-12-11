import { createHash, timingSafeEqual } from 'node:crypto';
import { getMaintenanceToken } from '../../../lib/server/env';
import { DbUnavailableError, getScanDb } from '../../../lib/server/db';
import { prewarmExamples, type PrewarmResult } from '../../../lib/server/prewarm';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
// The daily run also scans the example sites (lib/server/prewarm.ts); the caller waits up to 60 s.
export const maxDuration = 60;

/** Most abandoned scans one maintenance run frees (each is a separate database call). */
const MAX_RELEASES = 500;
/** ...and for at most this long, so the purge and the prewarm still fit inside maxDuration. */
const RELEASE_BUDGET_MS = 20_000;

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
 * Purge old rows, keep the backend awake and refresh the example sites' cached reports (called
 * daily by the keep-alive workflow).
 * Bearer MAINTENANCE_TOKEN; any other request is a 401. Never cached.
 */
export async function POST(request: Request): Promise<Response> {
  const startedAt = Date.now();
  const token = getMaintenanceToken();
  const header = request.headers.get('authorization') ?? '';
  const match = /^Bearer (.+)$/.exec(header);
  // With no token configured the endpoint is closed: always 401.
  if (!match || !token || !tokensMatch(match[1], token)) return unauthorized();

  try {
    const db = getScanDb();
    // Free abandoned scans first, one per call (each its own transaction), then purge.
    let released = 0;
    try {
      const stopAt = Date.now() + RELEASE_BUDGET_MS;
      while (released < MAX_RELEASES && Date.now() < stopAt && (await db.releaseAbandoned())) {
        released += 1;
      }
    } catch (error) {
      console.error(
        '[maintenance] release of abandoned scans failed:',
        error instanceof DbUnavailableError ? error.message : 'unknown',
      );
    }
    const counts = { ...(await db.maintenance()), abandoned: released };
    // A failed prewarm never fails the purge: the endpoint still answers 200 and says what happened.
    let prewarmed: PrewarmResult[] = [];
    try {
      prewarmed = await prewarmExamples(undefined, undefined, { requestStartedAt: startedAt });
    } catch (error) {
      console.error(
        '[maintenance] example prewarm failed:',
        error instanceof Error ? error.name : 'unknown',
      );
    }
    return Response.json({ success: true, purged: counts, prewarmed }, { headers: NO_STORE });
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
