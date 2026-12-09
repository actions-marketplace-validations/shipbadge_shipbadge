/**
 * A linear, bounded scan of the opening tags in HTML the scanner already fetched. The engine walks
 * the page once with `extractTags` and hands the same tag list to the mixed-content and
 * subresource-integrity checks (each also accepts raw HTML and walks it itself, for callers and
 * tests that have no list).
 *
 * Why not one big regex: target content is untrusted, and nested or unbounded quantifiers over a
 * 750 KB page can go quadratic. This walks `<` positions with `indexOf`, finds each tag end with a
 * bounded scan that honours quoted attribute values (a `>` inside quotes does not end the tag),
 * skips comments and the bodies of script, style, noscript, template and textarea elements, and
 * caps the input size, the tag length, the tag count and the total scanning work.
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

const NAME_CHAR_RE = /[a-z0-9_:.-]/i;
const MAX_NAME_CHARS = 32;
const ATTR_RE =
  /([^\s"'<>\/=]{1,40})(?:\s*=\s*(?:"([^"]{0,1500})"|'([^']{0,1500})'|([^\s"'<>`]{1,1500})))?/g;

/** Elements whose content is not part of the live document tree or is never parsed as markup. */
const SKIPPED_BODY_RE: Readonly<Record<string, RegExp>> = {
  script: /<\/script/gi,
  style: /<\/style/gi,
  noscript: /<\/noscript/gi,
  template: /<\/template/gi,
  textarea: /<\/textarea/gi,
};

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
 * Index of the `>` that ends the tag starting at `from` (just after the tag name), or -1. Quoted
 * attribute values may contain `>`; an unquoted `<` means the tag was never closed. Looks at no
 * more than MAX_TAG_CHARS characters; `work.n` accumulates the characters looked at.
 */
function findTagEnd(text: string, from: number, work: { n: number }): number {
  const limit = Math.min(text.length, from + MAX_TAG_CHARS);
  let quote = '';
  for (let k = from; k < limit; k++) {
    const ch = text[k];
    work.n++;
    if (quote !== '') {
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      // A quote only opens a value right after "=" (optionally spaced); elsewhere it is stray text.
      let b = k - 1;
      while (b >= from && (text[b] === ' ' || text[b] === '\t' || text[b] === '\n')) b--;
      if (b >= from && text[b] === '=') quote = ch;
    } else if (ch === '>') return k;
    else if (ch === '<') return -1;
  }
  return -1;
}

/**
 * Opening tags whose name is in `wanted`, in document order. Comments and the bodies of script,
 * style, noscript, template and textarea are skipped, so a URL inside inline JavaScript, a comment
 * or a `<noscript>` fallback is never reported. Names are whole: `<video-player>` is not `<video>`.
 */
export function extractTags(html: string, wanted: ReadonlySet<string>): HtmlTag[] {
  const text = html.length > MAX_HTML_CHARS ? html.slice(0, MAX_HTML_CHARS) : html;
  const out: HtmlTag[] = [];
  const work = { n: 0 };
  const maxWork = text.length * 4 + 10_000;
  let i = text.indexOf('<');
  while (i !== -1 && out.length < MAX_TAGS && work.n <= maxWork) {
    if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4);
      if (end === -1) break;
      i = text.indexOf('<', end + 3);
      continue;
    }
    let n = i + 1;
    while (n < text.length && n - i <= MAX_NAME_CHARS && NAME_CHAR_RE.test(text[n])) n++;
    const name = n - i - 1 > MAX_NAME_CHARS - 1 ? '' : text.slice(i + 1, n).toLowerCase();
    if (name === '' || !/^[a-z]/.test(name)) {
      i = text.indexOf('<', i + 1);
      continue;
    }
    const rawEnd = findTagEnd(text, n, work);
    if (rawEnd === -1) {
      i = text.indexOf('<', i + 1);
      continue;
    }
    if (wanted.has(name)) out.push({ name, attrs: parseAttrs(text.slice(n, rawEnd)) });
    const closeRe = SKIPPED_BODY_RE[name];
    let skipTo = rawEnd;
    if (closeRe !== undefined && text[rawEnd - 1] !== '/') {
      closeRe.lastIndex = rawEnd;
      const close = closeRe.exec(text);
      if (close === null) break;
      skipTo = close.index;
    }
    i = text.indexOf('<', skipTo);
  }
  return out;
}

/** Tags the page-level checks read; the engine extracts these once and shares the list. */
export const PAGE_TAG_NAMES: ReadonlySet<string> = new Set([
  'script',
  'link',
  'iframe',
  'embed',
  'object',
  'img',
  'audio',
  'video',
  'source',
  'form',
  'base',
  'meta',
]);

/**
 * The document base URL: the first `<base href>` resolved against the page address, when it is an
 * http(s) URL, else the page address itself. Relative `src` values resolve against this.
 */
export function documentBase(tags: readonly HtmlTag[], pageUrl: string | URL): URL {
  const page = typeof pageUrl === 'string' ? new URL(pageUrl) : pageUrl;
  for (const t of tags) {
    if (t.name !== 'base' || t.attrs.href === undefined) continue;
    try {
      const b = new URL(t.attrs.href.trim(), page);
      if (b.protocol === 'https:' || b.protocol === 'http:') return b;
    } catch {
      /* invalid base: the browser ignores it */
    }
    break; // only the first <base> with an href counts
  }
  return page;
}
