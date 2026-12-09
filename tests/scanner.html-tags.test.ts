import { describe, expect, it } from 'vitest';
import { extractTags, MAX_TAGS } from '../lib/scanner/rules/htmlTags';

const want = new Set(['script', 'img', 'a']);

describe('extractTags', () => {
  it('reads names and attributes in all quoting styles, case-insensitively', () => {
    const tags = extractTags(`<SCRIPT SRC="a.js" async></script><img src='b.png' alt=c>`, want);
    expect(tags).toEqual([
      { name: 'script', attrs: { src: 'a.js', async: '' } },
      { name: 'img', attrs: { src: 'b.png', alt: 'c' } },
    ]);
  });

  it('skips comments, and the bodies of script and style', () => {
    const html = `<!-- <img src="http://x/a.png"> --><script>var s='<img src="http://x/b.png">'</script><style>a{}</style><img src="c.png">`;
    expect(extractTags(html, want).map((t) => t.attrs.src)).toEqual([undefined, 'c.png']);
  });

  it('ignores closing tags and unwanted tags', () => {
    expect(extractTags('</img><div class="x"></div>', want)).toEqual([]);
  });

  it('adversarial input stays fast', () => {
    const cases = [
      '<img '.repeat(100_000),
      '<script '.repeat(80_000),
      '<img src="' + 'a'.repeat(500_000),
      '<'.repeat(500_000),
      '<!--'.repeat(100_000),
      '<script>'.repeat(60_000),
      '<img a=b '.repeat(50_000) + '>',
      `<img ${'a=b '.repeat(400)}>`.repeat(300),
      '<a ' + '"'.repeat(5_000) + '>',
    ];
    for (const c of cases) {
      const t0 = Date.now();
      extractTags(c, want);
      expect(Date.now() - t0).toBeLessThan(500);
    }
  });

  it('caps the number of tags returned', () => {
    expect(extractTags('<img src=a>'.repeat(MAX_TAGS + 500), want)).toHaveLength(MAX_TAGS);
  });
});
