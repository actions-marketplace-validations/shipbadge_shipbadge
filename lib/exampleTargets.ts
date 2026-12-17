import { normalizeHostname } from './hostname';

/**
 * The example sites offered as one-click chips on the scanner (see EXAMPLE_TARGETS in
 * lib/ui/siteConfig.ts), and how their reports are cached. This is the one allowlist: only these
 * exact URLs get the long cache lifetime and may be cached over plain http.
 */
export const EXAMPLE_SCAN_URLS = [
  'https://shipbadge.com/',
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

/**
 * Cache lifetime of a "popular" target: one live-scanned at least 3 times in the last hour keeps
 * its report this long instead of SCAN_CACHE_TTL_SEC (the database decides popularity).
 */
export const POPULAR_CACHE_TTL_SEC = 60 * 60;

/** How old a stored report may be and still be served when a target has hit its daily cap (the 2-day retention). */
export const STALE_MAX_AGE_SEC = 2 * 24 * 60 * 60;

/** True for the pre-warmed example targets (exact scheme and host): exempt from the per-target cap. */
export function isExampleTarget(target: URL): boolean {
  return isExample(target);
}

function isExample(target: URL): boolean {
  return EXAMPLE_SCAN_URLS.some((u) => {
    const e = new URL(u);
    return e.protocol === target.protocol && e.hostname === normalizeHostname(target.hostname);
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
  const host = normalizeHostname(target.hostname);
  if (target.protocol === 'https:') return host;
  if (target.protocol === 'http:' && isExample(target)) return `${host}:http`;
  return null;
}

/** Cache lifetime for a cacheable scan: the long one for an example site, else the normal one. */
export function cacheTtlSecFor(target: URL, normalTtlSec: number): number {
  return isExample(target) ? Math.max(normalTtlSec, EXAMPLE_CACHE_TTL_SEC) : normalTtlSec;
}
