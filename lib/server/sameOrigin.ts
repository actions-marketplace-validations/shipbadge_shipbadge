import { SITE_URL } from '../site';

/**
 * True when a browser request comes from this site. Browsers send an Origin header on a
 * cross-site POST, so a present Origin must be this request's own origin or the canonical site;
 * a request with no Origin (curl, a server, an agent) is not a cross-site browser request and
 * passes. Used by endpoints that act on a browser's behalf.
 */
export function isSameOriginRequest(request: Request): boolean {
  const origin = request.headers.get('origin');
  if (origin === null) return true;
  let host: string;
  try {
    host = new URL(origin).host.toLowerCase();
  } catch {
    return false; // "null" or garbage
  }
  const own = new Set<string>([new URL(SITE_URL).host]);
  try {
    own.add(new URL(request.url).host.toLowerCase());
  } catch {
    /* no URL host */
  }
  for (const h of ['host', 'x-forwarded-host']) {
    const v = request.headers.get(h)?.split(',')[0]?.trim().toLowerCase();
    if (v) own.add(v);
  }
  return own.has(host);
}

/** True when the Content-Type is application/json (parameters such as charset are fine). */
export function isJsonRequest(request: Request): boolean {
  const type = request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase();
  return type === 'application/json';
}
