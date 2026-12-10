import { describe, expect, it, vi } from 'vitest';

async function headersWith(indexable: string | undefined) {
  vi.resetModules();
  vi.stubEnv('SITE_INDEXABLE', indexable ?? '');
  vi.stubEnv('NODE_ENV', 'production');
  const mod = await import('../next.config');
  const rules = await mod.default.headers!();
  vi.unstubAllEnvs();
  return Object.fromEntries(rules[0].headers.map((h) => [h.key, h.value]));
}

describe('next.config security headers', () => {
  it('sets the required headers on every route', async () => {
    const h = await headersWith(undefined);
    expect(h['X-Frame-Options']).toBe('DENY');
    expect(h['X-Content-Type-Options']).toBe('nosniff');
    expect(h['Referrer-Policy']).toBe('strict-origin-when-cross-origin');
    expect(h['Permissions-Policy']).toMatch(/camera=\(\)/);
    expect(h['Strict-Transport-Security']).toMatch(/max-age=\d+/);
  });

  it('has a CSP without unsafe-eval and with frame-ancestors none', async () => {
    const csp = (await headersWith(undefined))['Content-Security-Policy'];
    expect(csp).toContain("default-src 'self'");
    expect(csp).not.toContain('unsafe-eval');
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).not.toMatch(/https?:\/\//);
  });

  it('is noindex by default and indexable only when SITE_INDEXABLE=true', async () => {
    expect((await headersWith(undefined))['X-Robots-Tag']).toBe('noindex, nofollow');
    expect((await headersWith('false'))['X-Robots-Tag']).toBe('noindex, nofollow');
    expect((await headersWith('true'))['X-Robots-Tag']).toBeUndefined();
  });
});

describe('shared report pages', () => {
  it('always send X-Robots-Tag: noindex, even when the site is indexable', async () => {
    vi.resetModules();
    vi.stubEnv('SITE_INDEXABLE', 'true');
    const { default: config } = await import('../next.config');
    const rules = await config.headers!();
    vi.unstubAllEnvs();
    const all = Object.fromEntries(rules[0].headers.map((h) => [h.key, h.value]));
    expect(all['X-Robots-Tag']).toBeUndefined(); // the rest of the site is indexable
    const rule = rules.find((r) => r.source === '/r/:path*')!;
    expect(rule.headers).toEqual([{ key: 'X-Robots-Tag', value: 'noindex, nofollow' }]);
  });
});
