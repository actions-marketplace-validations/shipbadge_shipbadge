/**
 * Optional scanner opt-out list (SCANNER_DENYLIST, comma-separated hostnames / suffixes).
 * Pure module with no config imports, so it is safe to load from the SSRF guard.
 */

const DENYLIST_ENTRY_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * Parse SCANNER_DENYLIST (comma-separated hostnames or suffixes). "example.com", ".example.com"
 * and "*.example.com" all deny example.com and every subdomain of it. Lenient on purpose:
 * `https://` prefixes, a trailing `/` and a `:port` are stripped; entries are lowercased with any
 * trailing dot removed. Anything else that is not a plain multi-label hostname (single labels such
 * as "com", paths, queries, credentials, spaces) is returned in `invalid` and must be dropped.
 * Never throws.
 */
export function parseScannerDenylist(raw: string | undefined): {
  entries: string[];
  invalid: string[];
} {
  const entries: string[] = [];
  const invalid: string[] = [];
  for (const part of (raw ?? '').split(',')) {
    const original = part.trim();
    if (!original) continue;
    const host = original
      .toLowerCase()
      .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
      .replace(/\/+$/, '')
      .replace(/:\d{1,5}$/, '')
      .replace(/^\*?\./, '')
      .replace(/\.$/, '');
    if (DENYLIST_ENTRY_RE.test(host)) entries.push(host);
    else invalid.push(original);
  }
  return { entries: [...new Set(entries)], invalid };
}

let cached: { raw: string | undefined; entries: string[] } | undefined;

/** Parsed SCANNER_DENYLIST; invalid entries are dropped with a warning. */
function denylistEntries(): string[] {
  const raw = process.env.SCANNER_DENYLIST;
  if (!cached || cached.raw !== raw) {
    const { entries, invalid } = parseScannerDenylist(raw);
    if (invalid.length > 0) {
      // Warn once per distinct value; a bad entry must never take the scanner down.
      console.warn(
        `[scanner] SCANNER_DENYLIST: ignoring ${invalid.length} invalid entr${invalid.length === 1 ? 'y' : 'ies'} ` +
          `(${invalid
            .slice(0, 5)
            .map((e) => JSON.stringify(e.slice(0, 60)))
            .join(', ')}); expected hostnames like "example.com"`,
      );
    }
    cached = { raw, entries };
  }
  return cached.entries;
}

/** Load (and warn about) the configured denylist; called at startup validation. Never throws. */
export function loadScannerDenylist(): string[] {
  return denylistEntries();
}

/** True when hostname equals a denylisted entry or is a subdomain of one. */
export function isDenylistedHost(hostname: string): boolean {
  const host = hostname.replace(/\.$/, '').toLowerCase();
  return denylistEntries().some((entry) => host === entry || host.endsWith(`.${entry}`));
}
