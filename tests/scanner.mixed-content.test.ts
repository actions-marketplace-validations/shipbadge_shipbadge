import { describe, expect, it } from 'vitest';
import { analyzeMixedContent } from '../lib/scanner/rules/mixedContent';
import { extractTags, PAGE_TAG_NAMES } from '../lib/scanner/rules/htmlTags';

const U = 'https://app.test/';
const run = (html: string, https = true) => analyzeMixedContent(html, U, https);

describe('analyzeMixedContent', () => {
  it('clean https page', () => {
    expect(
      run(
        '<script src="https://cdn.test/a.js"></script><img src="/a.png"><img src="//cdn.test/b.png"><a href="http://other.test/">x</a>',
      ),
    ).toEqual([]);
  });

  it('http script and iframe are medium (one finding, urls without query)', () => {
    const f = run(
      '<script src="http://cdn.test/a.js?token=abc"></script><iframe src="HTTP://frame.test/x"></iframe>',
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'medium', ruleId: 'mixed.active' });
    expect(f[0].evidence).toContain('script http://cdn.test/a.js');
    expect(f[0].evidence).toContain('iframe');
    expect(f[0].evidence).not.toContain('token=abc');
  });

  it('http stylesheet is active, canonical/alternate link is not', () => {
    expect(run('<link rel="stylesheet" href="http://c.test/a.css">')[0].severity).toBe('medium');
    expect(
      run(
        '<link rel="canonical" href="http://app.test/"><link rel="alternate" href="http://app.test/x">',
      ),
    ).toEqual([]);
  });

  it('http images, audio and video are low', () => {
    const f = run(
      '<img src="http://i.test/a.png"><video src="http://i.test/v.mp4"></video><source src="http://i.test/s">',
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'low', ruleId: 'mixed.passive' });
  });

  it('http form action is medium and separate', () => {
    const f = run(
      '<form action="http://pay.test/submit" method="post"></form><form action="/ok"></form>',
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'medium', ruleId: 'mixed.form_action' });
  });

  it('reports each class separately', () => {
    const f = run(
      '<script src="http://a.test/x.js"></script><img src="http://a.test/x.png"><form action="http://a.test/"></form>',
    );
    expect(f.map((x) => x.ruleId).sort()).toEqual([
      'mixed.active',
      'mixed.form_action',
      'mixed.passive',
    ]);
  });

  it('nothing on a plain http page (already reported as not HTTPS)', () => {
    expect(run('<script src="http://a.test/x.js"></script>', false)).toEqual([]);
  });

  it('urls in comments and inline scripts do not count', () => {
    expect(
      run(
        '<!-- <script src="http://a.test/x.js"> --><script>document.write(\'<img src="http://a.test/a.png">\')</script>',
      ),
    ).toEqual([]);
  });

  it('truncates a long list', () => {
    const html = Array.from({ length: 20 }, (_, i) => `<img src="http://i.test/${i}.png">`).join(
      '',
    );
    expect(run(html)[0].evidence).toMatch(/\+15 more/);
  });

  it('adversarial html is fast', () => {
    for (const html of [
      '<img src="http://a.test/'.repeat(60_000),
      '<script src=http://x '.repeat(40_000),
      '<form action="http://'.repeat(40_000) + '>',
    ]) {
      const t0 = Date.now();
      run(html);
      expect(Date.now() - t0).toBeLessThan(500);
    }
  });
});

describe('upgrade-insecure-requests', () => {
  const page =
    '<script src="http://cdn.test/a.js"></script><img src="http://i.test/a.png"><form action="http://f.test/post"></form>';
  const withCsp = (value: string) => new Headers([['content-security-policy', value]]);

  it('without the directive, all three findings appear', () => {
    expect(
      analyzeMixedContent(page, U, true)
        .map((x) => x.ruleId)
        .sort(),
    ).toEqual(['mixed.active', 'mixed.form_action', 'mixed.passive']);
  });

  it.each([
    "default-src 'self'; upgrade-insecure-requests",
    'upgrade-insecure-requests',
    "upgrade-insecure-requests; default-src 'self'",
    "DEFAULT-SRC 'self'; UPGRADE-INSECURE-REQUESTS",
  ])('CSP header %s skips active and passive findings, keeps the form at low', (csp) => {
    const f = analyzeMixedContent(page, U, true, withCsp(csp));
    expect(f.map((x) => x.ruleId)).toEqual(['mixed.form_action']);
    expect(f[0].severity).toBe('low');
    expect(f[0].description).toMatch(/upgrade-insecure-requests/);
    expect(f[0].evidence).toContain('form http://f.test/post');
  });

  it('a meta http-equiv CSP counts the same way', () => {
    const f = analyzeMixedContent(
      `<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">${page}`,
      U,
      true,
    );
    expect(f.map((x) => x.ruleId)).toEqual(['mixed.form_action']);
    expect(f[0].severity).toBe('low');
  });

  it('a CSP without the directive, a look-alike token and a report-only header do not skip', () => {
    for (const h of [
      withCsp("default-src 'self'"),
      withCsp('x-upgrade-insecure-requests-not'),
      new Headers([['content-security-policy-report-only', 'upgrade-insecure-requests']]),
    ]) {
      expect(analyzeMixedContent(page, U, true, h)).toHaveLength(3);
    }
    expect(
      analyzeMixedContent(
        `<meta name="description" content="upgrade-insecure-requests">${page}`,
        U,
        true,
      ),
    ).toHaveLength(3);
  });

  it('only a form: low with the directive, medium without', () => {
    const only = '<form action="http://f.test/post"></form>';
    expect(analyzeMixedContent(only, U, true)[0].severity).toBe('medium');
    expect(
      analyzeMixedContent(only, U, true, withCsp('upgrade-insecure-requests'))[0].severity,
    ).toBe('low');
  });
});

describe('document base and noscript', () => {
  it('resolves relative URLs against <base href>', () => {
    const f = analyzeMixedContent(
      '<base href="http://cdn.test/lib/"><script src="a.js"></script>',
      U,
      true,
    );
    expect(f).toHaveLength(1);
    expect(f[0].evidence).toContain('script http://cdn.test/lib/a.js');
  });

  it('a https base keeps relative URLs safe, and a protocol-relative URL follows the page', () => {
    expect(
      analyzeMixedContent('<base href="https://cdn.test/"><script src="a.js"></script>', U, true),
    ).toEqual([]);
    expect(analyzeMixedContent('<script src="//cdn.test/a.js"></script>', U, true)).toEqual([]);
  });

  it('content inside noscript, template and textarea is not reported', () => {
    expect(
      analyzeMixedContent(
        '<noscript><img src="http://i.test/p.gif"></noscript><template><script src="http://t.test/a.js"></script></template><textarea><img src="http://i.test/b.gif"></textarea>',
        U,
        true,
      ),
    ).toEqual([]);
  });

  it('accepts a tag list from extractTags', () => {
    const tags = extractTags('<img src="http://i.test/a.png">', PAGE_TAG_NAMES);
    expect(analyzeMixedContent(tags, U, true)).toHaveLength(1);
  });
});
