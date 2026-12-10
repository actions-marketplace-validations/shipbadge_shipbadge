import { normalizeHostname } from '../hostname';
import { z } from 'zod';

/** Friendly INVALID_URL message shared by every scan route. */
export const SCAN_URL_HINT = 'Enter a website address like example.com or https://example.com';

const MAX_SCAN_URL_LENGTH = 2048;
/** `scheme://` at the start (any scheme, so ftp:// or file:// can be rejected explicitly). */
const SCHEME_WITH_SLASHES_RE = /^([a-z][a-z0-9+.-]*):\/\//i;
/** `word:` at the start, e.g. javascript:, data:, mailto:, or the host part of `host:port`. */
const LEADING_SCHEME_RE = /^([a-z][a-z0-9+.-]*):(.*)$/is;
/** What follows `host:` when the input is a bare `host:port[/path]`. */
const PORT_THEN_PATH_RE = /^\d{1,5}(?:[/?#]|$)/;
/**
 * Parsed (lowercased, punycoded) hostname: DNS labels of letters, digits, '-' and '_' with an
 * optional trailing dot, an IPv4 address, or a bracketed IPv6 literal. Rejects '.', '-', '...'.
 */
const HOSTNAME_RE =
  /^(?:\[[0-9a-f:.]+\]|(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.?)$/;

/**
 * Normalise what a user typed into an absolute http(s) URL, or return null when it is not a
 * website address. Accepts bare hosts and IPs (`example.com`, `8.8.8.8`, `example.com/path`,
 * `example.com:8443`) by assuming https, and matches the scheme case-insensitively
 * (`HTTPS://GITHUB.COM` -> `https://github.com/`). Rejects every other scheme (javascript:,
 * data:, file:, ftp:, ...), empty input, and anything with whitespace inside it.
 *
 * Only the format is checked here. Whether the target is allowed (SSRF guard) and whether it
 * exists (DNS) is decided later by validateScanTarget.
 */
export function normalizeScanUrl(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  const trimmed = input.trim();
  if (!trimmed || trimmed.length > MAX_SCAN_URL_LENGTH) return null;
  // "not a url", "exa mple.com", tabs/newlines inside: never a website address.
  if (/\s/.test(trimmed)) return null;

  let candidate: string;
  const withSlashes = SCHEME_WITH_SLASHES_RE.exec(trimmed);
  if (withSlashes) {
    const scheme = withSlashes[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') return null;
    candidate = scheme + trimmed.slice(withSlashes[1].length);
  } else if (trimmed.startsWith('//')) {
    candidate = `https:${trimmed}`;
  } else if (trimmed.startsWith('/')) {
    return null; // a path, not a website
  } else {
    const leading = LEADING_SCHEME_RE.exec(trimmed);
    // `example.com:8443` is a host with a port; `javascript:alert(1)` / `data:...` are other schemes.
    if (leading && !PORT_THEN_PATH_RE.test(leading[2])) return null;
    candidate = `https://${trimmed}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  // `example.com.` and `example.com` are one site: strip the root dot so they share cache and caps.
  if (parsed.hostname.endsWith('.')) parsed.hostname = normalizeHostname(parsed.hostname);
  if (!parsed.hostname || parsed.hostname.length > 254 || !HOSTNAME_RE.test(parsed.hostname))
    return null;
  // A fragment is never sent to a server and must not make two scans of one page look different.
  parsed.hash = '';
  return parsed.href.length > MAX_SCAN_URL_LENGTH ? null : parsed.href;
}

/** `url` field for scan request bodies: normalised with normalizeScanUrl, or a SCAN_URL_HINT issue. */
export const scanUrlSchema = z.unknown().transform((value, ctx) => {
  const url = normalizeScanUrl(value);
  if (url === null) {
    ctx.addIssue({ code: 'custom', message: SCAN_URL_HINT });
    return z.NEVER;
  }
  return url;
});

export const scanRequestBodySchema = z.object({ url: scanUrlSchema });
