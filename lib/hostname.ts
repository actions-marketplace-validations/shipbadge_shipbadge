/**
 * The one way a hostname is normalised for keys and comparisons: lowercase, without the trailing
 * dot of a fully qualified name ("Example.com." is "example.com"). No server-only imports, so the
 * cache key code and the scanner's SSRF guard share it.
 */
export function normalizeHostname(hostname: string): string {
  return hostname.replace(/\.$/, '').toLowerCase();
}
