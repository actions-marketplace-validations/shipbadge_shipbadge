/**
 * A linear, bounded scan of the opening tags in HTML the scanner already fetched. Shared by the
 * mixed-content and subresource-integrity checks so the page is walked once.
 *
 * Why not one big regex: target content is untrusted, and nested or unbounded quantifiers over a
 * 750 KB page can go quadratic. This walks `<` positions with `indexOf`, remembers the next `>` so
 * an input like "<img <img <img ..." (no closing bracket) is still O(n), skips comments and the
 * bodies of script/style elements, and caps the input size, the tag length and the tag count.
 */

/** Characters of HTML inspected; the engine already caps a page at 750 KB (quick) / 1.5 MB (deep). */
export const MAX_HTML_CHARS = 600_000;
/** An opening tag longer than this is skipped (not parsed). */
export const MAX_TAG_CHARS = 2_000;
/** Most tags of interest returned from one page. */
export const MAX_TAGS = 1_500;

export interface HtmlTag {
  /** Lower-case tag name, e.g. 'script'. */
  name: string;
  /** Attribute names (lower-case) to their raw values; valueless attributes map to ''. */
  attrs: Record<string, string>;
}

const NAME_CHAR_RE = /[a-z0-9]/i;
const ATTR_RE =
  /([^\s"'<>\/=]{1,40})(?:\s*=\s*(?:"([^"]{0,1500})"|'([^']{0,1500})'|([^\s"'<>`]{1,1500})))?/g;

const CLOSE_SCRIPT_RE = /<\/script/gi;
const CLOSE_STYLE_RE = /<\/style/gi;

function parseAttrs(body: string): Record<string, string> {
  const attrs: Record<string, string> = Object.create(null) as Record<string, string>;
  ATTR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = ATTR_RE.exec(body)) !== null && guard++ < 60) {
    const name = m[1].toLowerCase();
    if (!(name in attrs)) attrs[name] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return attrs;
}

/**
 * Opening tags whose name is in `wanted`, in document order. Script and style bodies and HTML
 * comments are skipped, so a URL inside inline JavaScript or a comment is never reported.
 */
export function extractTags(html: string, wanted: ReadonlySet<string>): HtmlTag[] {
  const text = html.length > MAX_HTML_CHARS ? html.slice(0, MAX_HTML_CHARS) : html;
  const out: HtmlTag[] = [];
  let i = text.indexOf('<');
  let nextGt = -2; // -2: not looked up yet, -1: no '>' left anywhere after the last lookup
  while (i !== -1 && out.length < MAX_TAGS) {
    if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4);
      if (end === -1) break;
      i = text.indexOf('<', end + 3);
      continue;
    }
    let n = i + 1;
    while (n < text.length && n - i <= 20 && NAME_CHAR_RE.test(text[n])) n++;
    const name = text.slice(i + 1, n).toLowerCase();
    if (name === '') {
      i = text.indexOf('<', i + 1);
      continue;
    }
    if (nextGt !== -1 && nextGt < i) nextGt = text.indexOf('>', i);
    if (nextGt === -1) break;
    const rawEnd = nextGt;
    let skipTo = i + 1;
    if (rawEnd - i <= MAX_TAG_CHARS && wanted.has(name)) {
      out.push({ name, attrs: parseAttrs(text.slice(n, rawEnd)) });
    }
    if (name === 'script' || name === 'style') {
      const closeRe = name === 'script' ? CLOSE_SCRIPT_RE : CLOSE_STYLE_RE;
      closeRe.lastIndex = rawEnd;
      const close = closeRe.exec(text);
      if (close === null) break;
      skipTo = close.index;
    } else {
      skipTo = rawEnd;
    }
    i = text.indexOf('<', skipTo);
  }
  return out;
}
