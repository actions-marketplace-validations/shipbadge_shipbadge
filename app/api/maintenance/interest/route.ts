import { getMaintenanceToken } from '../../../../lib/server/env';
import { DbUnavailableError, getScanDb } from '../../../../lib/server/db';
import { tokensMatch } from '../route';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const NO_STORE = { 'Cache-Control': 'no-store' };
const DAYS = 60;

/**
 * Daily "team tier" interest counts of the last 60 days, newest first. Bearer MAINTENANCE_TOKEN,
 * like the other maintenance routes (with no token configured the endpoint is closed: 401).
 */
export async function GET(request: Request): Promise<Response> {
  const token = getMaintenanceToken();
  const match = /^Bearer (.+)$/.exec(request.headers.get('authorization') ?? '');
  if (!match || !token || !tokensMatch(match[1], token)) {
    return Response.json(
      { success: false, error: 'Unauthorized.' },
      { status: 401, headers: { ...NO_STORE, 'WWW-Authenticate': 'Bearer' } },
    );
  }
  try {
    const days = await getScanDb().interestDaily(DAYS);
    return Response.json({ success: true, days }, { headers: NO_STORE });
  } catch (error) {
    console.error(
      '[maintenance/interest] failed:',
      error instanceof DbUnavailableError ? error.message : 'unknown',
    );
    return Response.json(
      { success: false, error: 'Database unavailable.' },
      { status: 503, headers: NO_STORE },
    );
  }
}
