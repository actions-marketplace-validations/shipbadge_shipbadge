import 'server-only';
import { SITE_URL } from '../site';

/**
 * Cross-site request guard for the JSON POST endpoints (/api/scan, /api/mcp).
 *
 * A browser always sends `Origin` on a cross-site POST. If it is present it must be this site: the
 * request's own scheme and host as seen through CloudFront / Amplify (`X-Forwarded-Host`, `Host`)
 * or the canonical SITE_URL. Requests without `Origin` (the CLI, MCP clients, curl) are allowed:
 * those are not browsers acting for someone else's page. Content-Type must be application/json,
 * which a cross-site form or a no-cors fetch cannot send without a CORS preflight (and there is no
 * CORS allowance here).
 */

export type GuardFailure = {
  status: 403 | 415;
  code: 'FORBIDDEN_ORIGIN' | 'UNSUPPORTED_MEDIA_TYPE';
};

const first = (v: string | null): string | undefined => v?.split(',')[0]?.trim() || undefined;

function ownOrigins(request: Request): Set<string> {
  const url = new URL(request.url);
  const protos = new Set([
    first(request.headers.get('x-forwarded-proto')) ?? url.protocol.slice(0, -1),
  ]);
  const hosts = new Set(
    [first(request.headers.get('x-forwarded-host')), first(request.headers.get('host')), url.host]
      .filter((h): h is string => !!h)
      .map((h) => h.toLowerCase()),
  );
  const out = new Set<string>([new URL(SITE_URL).origin]);
  for (const p of protos) for (const h of hosts) out.add(`${p}://${h}`);
  return out;
}

export function isSameOrigin(request: Request): boolean {
  const origin = request.headers.get('origin');
  if (origin === null) return true;
  let normalized: string;
  try {
    normalized = new URL(origin).origin.toLowerCase();
  } catch {
    return false; // "null" (sandboxed or redirected) and garbage
  }
  return ownOrigins(request).has(normalized);
}

export function isJsonContentType(request: Request): boolean {
  const type = request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase();
  return type === 'application/json';
}

/** null when the request may proceed. The origin check comes first. */
export function checkJsonPost(request: Request): GuardFailure | null {
  if (!isSameOrigin(request)) return { status: 403, code: 'FORBIDDEN_ORIGIN' };
  if (!isJsonContentType(request)) return { status: 415, code: 'UNSUPPORTED_MEDIA_TYPE' };
  return null;
}

export const GUARD_MESSAGES = {
  FORBIDDEN_ORIGIN: 'Cross-site requests are not accepted.',
  UNSUPPORTED_MEDIA_TYPE: 'Send the request with Content-Type: application/json.',
} as const;
