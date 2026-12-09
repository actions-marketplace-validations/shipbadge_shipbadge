/**
 * The example sites offered as one-click chips on the scanner (see EXAMPLE_TARGETS in
 * lib/ui/siteConfig.ts), and how their reports are cached. This is the one allowlist: only these
 * exact URLs get the long cache lifetime and may be cached over plain http.
 */
export const EXAMPLE_SCAN_URLS = [
  'https://expired.badssl.com/',
  'https://self-signed.badssl.com/',
  'http://http.badssl.com/',
  'https://example.com/',
] as const;

/**
 * How long a stored report of an example site is served again. A little over a day, so the report
 * written by the daily maintenance run (POST /api/maintenance) is still fresh when the next run
 * replaces it. Normal sites use SCAN_CACHE_TTL_SEC (600 s by default).
 */
export const EXAMPLE_CACHE_TTL_SEC = 26 * 60 * 60;

/** A plain home page: no path, query, credentials or port. */
function isPlainHome(target: URL): boolean {
  return target.port === '' && target.pathname === '/' && target.search === '';
}

function isExample(target: URL): boolean {
  return EXAMPLE_SCAN_URLS.some((u) => {
    const e = new URL(u);
    return e.protocol === target.protocol && e.hostname === target.hostname.toLowerCase();
  });
}

/**
 * The key a scan's report is stored and looked up under, or null when the scan is not cached. A
 * plain https home page is cached under its hostname. A plain http home page is cached only for an
 * example site (its "no HTTPS" report is the point of that chip), under `host:http` so it can never
 * be served for the https site of the same name.
 */
export function scanCacheKey(target: URL): string | null {
  if (!isPlainHome(target)) return null;
  const host = target.hostname.toLowerCase();
  if (target.protocol === 'https:') return host;
  if (target.protocol === 'http:' && isExample(target)) return `${host}:http`;
  return null;
}

/** Cache lifetime for a cacheable scan: the long one for an example site, else the normal one. */
export function cacheTtlSecFor(target: URL, normalTtlSec: number): number {
  return isExample(target) ? Math.max(normalTtlSec, EXAMPLE_CACHE_TTL_SEC) : normalTtlSec;
}
