import { createHash } from 'node:crypto';
import { SERVER_CARD_MEDIA_TYPE, serverCard } from '../../../../lib/mcpServerCard';

export const runtime = 'nodejs';

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET',
  'Access-Control-Allow-Headers': 'Content-Type, If-None-Match',
  'Access-Control-Expose-Headers': 'ETag',
};

/** The MCP Server Card: public, read-only, cacheable metadata (SEP-2127). */
export function GET(request: Request): Response {
  const body = JSON.stringify(serverCard());
  const etag = `"${createHash('sha256').update(body).digest('hex').slice(0, 32)}"`;
  const headers = {
    ...CORS,
    ETag: etag,
    'Cache-Control': 'public, max-age=3600',
    'Content-Type': SERVER_CARD_MEDIA_TYPE,
  };
  if (request.headers.get('if-none-match') === etag)
    return new Response(null, { status: 304, headers });
  return new Response(body, { headers });
}

export function OPTIONS(): Response {
  return new Response(null, { status: 204, headers: CORS });
}
