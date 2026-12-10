import { getMaintenanceToken } from '../../../../lib/server/env';
import { DbUnavailableError, getScanDb } from '../../../../lib/server/db';
import { SHARE_ID_RE } from '../../../../lib/ui/sharedReport';
import { tokensMatch } from '../route';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const NO_STORE = { 'Cache-Control': 'no-store' };

/**
 * Operator takedown of one shared report: body `{"id": "<share id>"}`, bearer MAINTENANCE_TOKEN
 * (the same token as POST /api/maintenance; with none configured the endpoint is closed). Used for
 * removal requests; a creator cannot revoke their own link.
 */
export async function POST(request: Request): Promise<Response> {
  const token = getMaintenanceToken();
  const match = /^Bearer (.+)$/.exec(request.headers.get('authorization') ?? '');
  if (!match || !token || !tokensMatch(match[1], token)) {
    return Response.json(
      { success: false, error: 'Unauthorized.' },
      { status: 401, headers: { ...NO_STORE, 'WWW-Authenticate': 'Bearer' } },
    );
  }
  let id: unknown;
  try {
    id = ((await request.json()) as { id?: unknown } | null)?.id;
  } catch {
    id = undefined;
  }
  if (typeof id !== 'string' || !SHARE_ID_RE.test(id)) {
    return Response.json(
      { success: false, error: 'Send {"id": "<share id>"}.', code: 'INVALID_ID' },
      { status: 400, headers: NO_STORE },
    );
  }
  try {
    const deleted = await getScanDb().shareDelete(id);
    return Response.json({ success: true, deleted }, { headers: NO_STORE });
  } catch (error) {
    console.error(
      '[share-delete] failed:',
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
