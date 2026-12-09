import { describe, expect, it } from 'vitest';
import { analyzeSri } from '../lib/scanner/rules/sri';
import { extractTags, PAGE_TAG_NAMES } from '../lib/scanner/rules/htmlTags';

const U = 'https://www.app.test/';

describe('analyzeSri', () => {
  it('flags a third-party script without integrity (low), listing hosts only', () => {
    const f = analyzeSri(
      '<script src="https://cdn.jsdelivr.net/npm/x@1/a.js?k=1"></script><script src="https://cdn.jsdelivr.net/npm/y.js"></script>',
      U,
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'low', ruleId: 'sri.missing' });
    expect(f[0].evidence).toContain('cdn.jsdelivr.net (2)');
    expect(f[0].evidence).not.toContain('npm/x');
  });

  it('passes when integrity is present', () => {
    expect(
      analyzeSri(
        '<script src="https://cdn.jsdelivr.net/a.js" integrity="sha384-abc" crossorigin="anonymous"></script>',
        U,
      ),
    ).toEqual([]);
  });

  it('skips same-site scripts: relative, same host, and sibling subdomains', () => {
    expect(
      analyzeSri(
        '<script src="/a.js"></script><script src="https://www.app.test/b.js"></script><script src="https://cdn.app.test/c.js"></script><script src="//static.app.test/d.js"></script>',
        U,
      ),
    ).toEqual([]);
  });

  it("skips the site's own asset domain (github.com -> githubassets.com) but not short or unrelated names", () => {
    const s = (src: string, page: string) =>
      analyzeSri(`<script src="${src}"></script>`, page).length;
    expect(s('https://github.githubassets.com/a.js', 'https://github.com/')).toBe(0);
    expect(s('https://www.googleapis.example.net/a.js', 'https://go.test/')).toBe(1);
    expect(s('https://shopify-cdn.net/a.js', 'https://shop.test/')).toBe(1);
    expect(s('https://example-static.net/a.js', 'https://example.com/')).toBe(0);
  });

  it('skips well-known vendors that must load unpinned', () => {
    expect(
      analyzeSri(
        '<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script><script src="https://js.stripe.com/v3/"></script>',
        U,
      ),
    ).toEqual([]);
  });

  it('treats multi-label suffixes correctly (other.co.uk is not app.co.uk)', () => {
    expect(
      analyzeSri('<script src="https://cdn.app.co.uk/a.js"></script>', 'https://app.co.uk/'),
    ).toEqual([]);
    expect(
      analyzeSri('<script src="https://other.co.uk/a.js"></script>', 'https://app.co.uk/'),
    ).toHaveLength(1);
  });

  it('ignores inline scripts, empty src, bad urls and non-http schemes', () => {
    expect(
      analyzeSri(
        '<script>x()</script><script src=""></script><script src="data:text/javascript,1"></script><script src="https://"></script>',
        U,
      ),
    ).toEqual([]);
  });

  it('caps listed hosts', () => {
    const html = Array.from(
      { length: 12 },
      (_, i) => `<script src="https://h${i}.other${i}.test/a.js"></script>`,
    ).join('');
    expect(analyzeSri(html, U)[0].evidence).toMatch(/\+6 more/);
  });

  it('adversarial html is fast', () => {
    const t0 = Date.now();
    analyzeSri('<script src="https://x.test/'.repeat(80_000), U);
    analyzeSri('<script src=a '.repeat(80_000), U);
    expect(Date.now() - t0).toBeLessThan(800);
  });
});

describe('own asset domain rule', () => {
  const run = (src: string, page = 'https://www.example.com/') =>
    analyzeSri(`<script src="${src}"></script>`, page);

  it.each([
    'https://example-static.net/a.js',
    'https://example-cdn.com/a.js',
    'https://examplecdn.net/a.js',
    'https://exampleassets.net/a.js',
    'https://example_media.org/a.js',
    'https://example-usercontent.com/a.js',
    'https://example-images.com/a.js',
    'https://example-img.com/a.js',
    'https://example-files.com/a.js',
    'https://examplestatic.com/a.js',
  ])('%s is first-party', (src) => expect(run(src)).toEqual([]));

  it.each([
    'https://example-analytics.net/a.js',
    'https://example1.xyz/a.js',
    'https://example-ads.com/a.js',
    'https://examples.com/a.js',
    'https://example-cdn-evil.com/a.js',
    'https://example-staticx.com/a.js',
    'https://exampleshop.com/a.js',
  ])('%s is third-party', (src) => expect(run(src)).toHaveLength(1));

  it('acme1.xyz is third-party for acme.com', () => {
    expect(run('https://acme1.xyz/a.js', 'https://www.acme.com/')).toHaveLength(1);
  });

  it('keeps githubassets.com first-party for github.com', () => {
    expect(run('https://github.githubassets.com/a.js', 'https://github.com/')).toEqual([]);
    expect(run('https://githubassets.com/a.js', 'https://github.com/')).toEqual([]);
  });

  it('a short page label never matches', () => {
    expect(run('https://abc-cdn.net/a.js', 'https://abc.com/')).toHaveLength(1);
  });

  it('never applies under shared-hosting suffixes', () => {
    // same tenant name, different platform host
    expect(
      run('https://myshop-cdn.myshopify.com/a.js', 'https://myshop.myshopify.com/'),
    ).toHaveLength(1);
    expect(run('https://acme-static.vercel.app/a.js', 'https://acme.vercel.app/')).toHaveLength(1);
    // page on a normal domain loading from a shared host that looks like its asset domain
    expect(run('https://example-cdn.github.io/a.js')).toHaveLength(1);
    expect(run('https://examplecdn.pages.dev/a.js')).toHaveLength(1);
  });

  it('tenants of one shared host are third-party to each other', () => {
    const f = run('https://bar.myshopify.com/a.js', 'https://foo.myshopify.com/');
    expect(f).toHaveLength(1);
    expect(f[0].evidence).toContain('bar.myshopify.com');
    expect(
      run(
        'https://b.execute-api.us-east-1.amazonaws.com/a.js',
        'https://a.execute-api.us-east-1.amazonaws.com/',
      ),
    ).toHaveLength(1);
    expect(
      run('https://bucket2.s3.amazonaws.com/a.js', 'https://bucket1.s3.amazonaws.com/'),
    ).toHaveLength(1);
  });

  it('the same tenant and its own subdomains are same-site', () => {
    expect(run('https://cdn.foo.myshopify.com/a.js', 'https://foo.myshopify.com/')).toEqual([]);
    expect(run('https://foo.myshopify.com/a.js', 'https://www.foo.myshopify.com/')).toEqual([]);
  });

  it('honours <base href> for relative script URLs', () => {
    const f = analyzeSri(
      '<base href="https://cdn.other.test/lib/"><script src="a.js"></script>',
      'https://www.example.com/',
    );
    expect(f).toHaveLength(1);
    expect(f[0].evidence).toContain('cdn.other.test');
  });

  it('accepts a tag list from extractTags', () => {
    const tags = extractTags('<script src="https://cdn.other.test/a.js"></script>', PAGE_TAG_NAMES);
    expect(analyzeSri(tags, 'https://www.example.com/')).toHaveLength(1);
  });
});
