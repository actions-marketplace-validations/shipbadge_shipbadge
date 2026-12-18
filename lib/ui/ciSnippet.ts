/**
 * The "Gate this in CI" workflow step shown with a scan result. Pure: the URL is cleaned and
 * quoted here, so nothing a site's address contains can change the YAML around it.
 */

// C0 and C1 control characters (tab, newline and NUL included), plus the Unicode line and
// paragraph separators, which YAML also treats as line breaks.
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const DNS_HOST_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.?$/i;
const IPV6_HOST_RE = /^\[[0-9a-f:.]+\]$/i;

/**
 * The scanned address reduced to origin and path: no credentials, query or fragment, so a token
 * in the address never ends up in a repository. Null when the text is not an absolute http(s)
 * URL, holds a control character, has an unsafe host, or contains a GitHub Actions expression.
 */
export function ciScanUrl(raw: string): string | null {
  if (UNSAFE_CHARS.test(raw)) return null;
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (!DNS_HOST_RE.test(u.hostname) && !IPV6_HOST_RE.test(u.hostname)) return null;
  if (u.pathname.includes('${{')) return null;
  return `${u.origin}${u.pathname}`;
}

/** A YAML single-quoted scalar: the only escape is a doubled quote, so every other character is literal. */
export function yamlSingleQuoted(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** A workflow step that fails the job on a high or critical finding, or null when there is no safe URL. */
export function ciWorkflowStep(scannedUrl: string): string | null {
  const url = ciScanUrl(scannedUrl);
  if (url === null) return null;
  return [
    '- name: Shipbadge scan',
    '  uses: shipbadge/shipbadge@v1',
    '  with:',
    `    url: ${yamlSingleQuoted(url)}`,
    '    fail-on: high',
  ].join('\n');
}
