/** Helpers for finding and recognising JavaScript source maps. */

// Line-comment (# or @ marker) and block-comment forms of the source map reference.
// (Do not write the directive literally in a comment here: bundlers would try to load it.)
const SOURCE_MAP_COMMENT_RE = /(?:\/\/|\/\*)[#@]\s*sourceMappingURL=([^\s*'"]+)/g;

export const MAX_SOURCE_MAP_REFERENCES_PER_FILE = 3;

/** Severity of a publicly readable source map (deep scans); the methodology page reads it too. */
export const SOURCE_MAP_SEVERITY = 'high' as const;

/** Absolute http(s) URLs of source maps referenced from `body` (data: URLs and junk are skipped). */
export function extractSourceMapUrls(body: string, baseUrl: string): string[] {
  const urls: string[] = [];
  SOURCE_MAP_COMMENT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SOURCE_MAP_COMMENT_RE.exec(body)) !== null) {
    const ref = m[1];
    if (/^data:/i.test(ref)) continue;
    try {
      const u = new URL(ref, baseUrl);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
      const href = u.toString();
      if (!urls.includes(href)) urls.push(href);
    } catch {
      /* ignore malformed reference */
    }
    if (urls.length >= MAX_SOURCE_MAP_REFERENCES_PER_FILE) break;
  }
  SOURCE_MAP_COMMENT_RE.lastIndex = 0;
  return urls;
}

/** `<script>.js` -> `<script>.js.map` (query/hash dropped); null for non-JS URLs. */
export function conventionalMapUrl(scriptUrl: string): string | null {
  try {
    const u = new URL(scriptUrl);
    if (!/\.m?js$/i.test(u.pathname)) return null;
    u.search = '';
    u.hash = '';
    u.pathname = `${u.pathname}.map`;
    return u.toString();
  } catch {
    return null;
  }
}

export function isSourceMapUrl(url: string): boolean {
  try {
    return new URL(url).pathname.toLowerCase().endsWith('.map');
  } catch {
    return false;
  }
}

/**
 * True when a 2xx body looks like a source map. The body may be truncated at the byte cap
 * (the "mappings" field comes last), so only the leading `version` field and a `sources` key are required.
 */
export function looksLikeSourceMap(status: number, body: string): boolean {
  if (status < 200 || status >= 300) return false;
  if (!/^\s*\{/.test(body)) return false;
  if (!/"version"\s*:\s*3/.test(body.slice(0, 2000))) return false;
  return /"sources"\s*:/.test(body) || /"mappings"\s*:/.test(body);
}
