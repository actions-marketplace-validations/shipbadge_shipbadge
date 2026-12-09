import { describe, expect, it } from 'vitest';
import { documentBase, extractTags, MAX_TAGS, PAGE_TAG_NAMES } from '../lib/scanner/rules/htmlTags';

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

describe('extractTags: tag boundaries and skipped bodies', () => {
  it('a > inside a quoted attribute value does not end the tag', () => {
    const tags = extractTags(
      `<img alt="a > b" src="http://x.test/a.png"><img title='x>y' src="/b.png">`,
      want,
    );
    expect(tags.map((t) => t.attrs.src)).toEqual(['http://x.test/a.png', '/b.png']);
    expect(tags[0].attrs.alt).toBe('a > b');
  });

  it('a stray quote outside an attribute value does not swallow the page', () => {
    const tags = extractTags(`<img alt=it's src="/a.png"><img src="/b.png">`, want);
    expect(tags.map((t) => t.attrs.src)).toEqual(['/a.png', '/b.png']);
  });

  it('skips noscript, template and textarea content, then resumes', () => {
    const html =
      '<noscript><img src="/n.png"></noscript><template><img src="/t.png"></template><textarea><img src="/x.png"></textarea><img src="/ok.png">';
    expect(extractTags(html, want).map((t) => t.attrs.src)).toEqual(['/ok.png']);
  });

  it('an unclosed noscript ends the scan instead of reporting its content', () => {
    expect(extractTags('<noscript><img src="/n.png">', want)).toEqual([]);
  });

  it('does not split hyphenated custom elements', () => {
    const html =
      '<video-player src="http://x.test/v"></video-player><style-x>.a{}</style-x><img src="/after.png"><script-lazy src="/s.js"></script-lazy>';
    expect(
      extractTags(html, new Set(['video', 'style', 'script', 'img'])).map((t) => t.name),
    ).toEqual(['img']);
    // <style-x> must not be treated as a <style> body: the img after it is still found
    expect(
      extractTags('<style-x><img src="/a.png"></style-x>', new Set(['img'])).map(
        (t) => t.attrs.src,
      ),
    ).toEqual(['/a.png']);
    expect(extractTags('<video-player src="/v">', new Set(['video-player']))).toHaveLength(1);
  });

  it('a real <style> body is still skipped', () => {
    expect(
      extractTags('<style>/* <img src="/s.png"> */</style><img src="/ok.png">', want).map(
        (t) => t.attrs.src,
      ),
    ).toEqual(['/ok.png']);
  });

  it('adversarial quotes stay fast', () => {
    const t0 = Date.now();
    for (const html of [
      '<img a="'.repeat(60_000),
      "<img a='x'>".repeat(40_000),
      '<img '.repeat(100_000) + '>',
    ]) {
      extractTags(html, want);
    }
    expect(Date.now() - t0).toBeLessThan(1500);
  });
});

describe('documentBase', () => {
  const tags = (html: string) => extractTags(html, PAGE_TAG_NAMES);
  it('uses the first <base href>, resolved against the page', () => {
    expect(documentBase(tags('<base href="/lib/">'), 'https://a.test/x/y').href).toBe(
      'https://a.test/lib/',
    );
    expect(
      documentBase(tags('<base href="https://c.test/b/"><base href="/no/">'), 'https://a.test/')
        .href,
    ).toBe('https://c.test/b/');
  });
  it('ignores a missing, invalid or non-http base', () => {
    expect(documentBase(tags('<base target="_blank">'), 'https://a.test/p').href).toBe(
      'https://a.test/p',
    );
    expect(documentBase(tags('<base href="javascript:x">'), 'https://a.test/p').href).toBe(
      'https://a.test/p',
    );
    expect(documentBase([], 'https://a.test/p').href).toBe('https://a.test/p');
  });
});
