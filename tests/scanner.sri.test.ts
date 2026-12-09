import { describe, expect, it } from 'vitest';
import { analyzeSri } from '../lib/scanner/rules/sri';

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
