import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHmac } from 'node:crypto';
import { mintBadgeToken, verifyBadgeToken, getBadgeKey, BADGE_TTL_SEC } from '../lib/server/badge';
import { renderBadgeSvg, badgeWidth, badgeLabel, BADGE_HEIGHT } from '../lib/badge/svg';
import { GET } from '../app/badge/[token]/route';
import { callScan, resetQuota, uniqueSite } from './helpers/scanRoute';

const m = vi.hoisted(() => ({ runScan: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: async (u: string) => new URL(u) };
});

const KEY = 'k'.repeat(64);
const OTHER_KEY = 'z'.repeat(64);
const NOW = Date.UTC(2026, 11, 20, 12, 0, 0);
const mint = (host = 'app.example', s = 97, a = 92, now = NOW, key: string | undefined = KEY) =>
  mintBadgeToken(host, s, a, now, key);

describe('badge token', () => {
  it('is b64url(JSON{h,s,a,exp}).b64url(first 16 bytes of HMAC-SHA256)', () => {
    const t = mint()!;
    const [payload, sig] = t.token.split('.');
    expect(JSON.parse(Buffer.from(payload, 'base64url').toString())).toEqual({
      h: 'app.example',
      s: 97,
      a: 92,
      exp: Math.floor(NOW / 1000) + BADGE_TTL_SEC,
    });
    const expected = createHmac('sha256', KEY).update(payload).digest().subarray(0, 16);
    expect(Buffer.from(sig, 'base64url').equals(expected)).toBe(true);
    expect(Buffer.from(sig, 'base64url')).toHaveLength(16);
    expect(t.token).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    expect(t.expiresAt).toBe(new Date((Math.floor(NOW / 1000) + 30 * 86400) * 1000).toISOString());
  });

  it('is issued only when both scores are at least 80', () => {
    expect(mint('a.test', 80, 80)).not.toBeNull();
    expect(mint('a.test', 79, 95)).toBeNull();
    expect(mint('a.test', 95, 79)).toBeNull();
    expect(mint('a.test', 100, 0)).toBeNull();
  });

  it('is off (null) without a usable key, and never throws', () => {
    expect(mintBadgeToken('a.test', 99, 99, NOW)).toBeNull(); // BADGE_HMAC_KEY unset
    expect(getBadgeKey({} as NodeJS.ProcessEnv)).toBeUndefined();
    expect(
      getBadgeKey({ BADGE_HMAC_KEY: 'short' } as unknown as NodeJS.ProcessEnv),
    ).toBeUndefined();
    expect(getBadgeKey({ BADGE_HMAC_KEY: KEY } as unknown as NodeJS.ProcessEnv)).toBe(KEY);
  });

  it('refuses a host that is not a plain hostname', () => {
    expect(mint('a b.test')).toBeNull();
    expect(mint('<svg>.test')).toBeNull();
  });

  it('verifies a real token and returns the claims', () => {
    const v = verifyBadgeToken(mint()!.token, NOW + 1000, KEY);
    expect(v).toEqual({
      ok: true,
      claims: { h: 'app.example', s: 97, a: 92, exp: Math.floor(NOW / 1000) + BADGE_TTL_SEC },
    });
  });

  it('rejects an expired token, a tampered payload, a wrong key and garbage', () => {
    const { token } = mint()!;
    expect(verifyBadgeToken(token, NOW + (BADGE_TTL_SEC + 1) * 1000, KEY)).toEqual({
      ok: false,
      reason: 'expired',
    });
    const [payload, sig] = token.split('.');
    const forged = Buffer.from(
      JSON.stringify({ h: 'evil.test', s: 100, a: 100, exp: 9999999999 }),
    ).toString('base64url');
    expect(verifyBadgeToken(`${forged}.${sig}`, NOW, KEY)).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
    expect(verifyBadgeToken(`${payload}.${'A'.repeat(sig.length)}`, NOW, KEY)).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
    expect(verifyBadgeToken(token, NOW, OTHER_KEY)).toEqual({ ok: false, reason: 'bad_signature' });
    expect(verifyBadgeToken(`${payload}.${sig.slice(0, 10)}`, NOW, KEY)).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
    for (const junk of ['', 'abc', 'a.b.c', '.', 'x'.repeat(1000), '<script>.x', `${payload}.`]) {
      expect(verifyBadgeToken(junk, NOW, KEY).ok).toBe(false);
    }
    expect(verifyBadgeToken(token, NOW, undefined)).toEqual({ ok: false, reason: 'off' });
  });

  it('rejects a correctly signed payload with out-of-range scores or a bad host', () => {
    const signed = (claims: unknown) => {
      const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const sig = createHmac('sha256', KEY)
        .update(payload)
        .digest()
        .subarray(0, 16)
        .toString('base64url');
      return `${payload}.${sig}`;
    };
    const exp = Math.floor(NOW / 1000) + 100;
    expect(verifyBadgeToken(signed({ h: 'a.test', s: 101, a: 90, exp }), NOW, KEY).ok).toBe(false);
    expect(verifyBadgeToken(signed({ h: '<x>', s: 90, a: 90, exp }), NOW, KEY).ok).toBe(false);
    expect(verifyBadgeToken(signed({ h: 'a.test', s: 90, a: 90 }), NOW, KEY).ok).toBe(false);
    expect(verifyBadgeToken(signed({ h: 'a.test', s: 90, a: 90, exp }), NOW, KEY).ok).toBe(true);
  });
});

describe('badge SVG', () => {
  it('real badge: accessible, Shields-style, with both scores', () => {
    const svg = renderBadgeSvg({ ai: 92, security: 97 });
    expect(svg).toMatch(/^<svg [^>]*role="img"/);
    expect(svg).toContain('aria-label="Deploylens · agent-ready · AI 92 · Security 97"');
    expect(svg).toContain('<title>Deploylens · agent-ready · AI 92 · Security 97</title>');
    for (const t of ['Deploylens', 'agent-ready', 'AI 92 · Security 97'])
      expect(svg).toContain(`>${t}</text>`);
    expect(svg).toContain(
      `width="${badgeWidth({ ai: 92, security: 97 })}" height="${BADGE_HEIGHT}"`,
    );
    expect(svg).not.toMatch(/<script|onload|href=/i);
  });

  it('neutral badge: grey, "Deploylens · scan your site"', () => {
    const svg = renderBadgeSvg(null);
    expect(svg).toContain('aria-label="Deploylens · scan your site"');
    expect(svg).toContain('#5b6475');
    expect(badgeLabel(null)).toBe('Deploylens · scan your site');
  });
});

describe('GET /badge/[token]', () => {
  beforeEach(() => vi.stubEnv('BADGE_HMAC_KEY', KEY));
  afterEach(() => vi.unstubAllEnvs());

  const get = (seg: string) =>
    GET(new Request(`http://localhost/badge/${seg}`), { params: Promise.resolve({ token: seg }) });

  it('.svg with a valid token: image/svg+xml, the scores, 1 hour cache', async () => {
    const { token } = mintBadgeToken('app.example', 97, 92)!;
    const res = await get(`${token}.svg`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toMatch(/^image\/svg\+xml/);
    expect(res.headers.get('cache-control')).toBe('public, max-age=3600, s-maxage=3600');
    expect(res.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
    const body = await res.text();
    expect(body).toContain('AI 92 · Security 97');
    expect(body).not.toContain('app.example');
  });

  it('.svg with an invalid, tampered or expired token: neutral grey SVG, 200, short cache', async () => {
    const { token } = mintBadgeToken('app.example', 97, 92)!;
    const [p, sig] = token.split('.');
    const expired = mintBadgeToken('app.example', 97, 92, Date.now() - (BADGE_TTL_SEC + 5) * 1000)!;
    for (const seg of [
      'garbage.svg',
      'x.svg',
      `${p}.${'A'.repeat(sig.length)}.svg`,
      `${expired.token}.svg`,
      '.svg',
    ]) {
      const res = await get(seg);
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toMatch(/^image\/svg\+xml/);
      expect(res.headers.get('cache-control')).toBe('public, max-age=300, s-maxage=300');
      expect(await res.text()).toContain('scan your site');
    }
  });

  it('without BADGE_HMAC_KEY every badge is the neutral one', async () => {
    const { token } = mintBadgeToken('app.example', 97, 92)!;
    vi.stubEnv('BADGE_HMAC_KEY', '');
    expect(await (await get(`${token}.svg`)).text()).toContain('scan your site');
  });

  it('no .svg: verification page with host, both scores, expiry, CTA; noindex; token only', async () => {
    const { token } = mintBadgeToken('app.example', 97, 92)!;
    const res = await get(token);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toMatch(/^text\/html/);
    expect(res.headers.get('x-robots-tag')).toMatch(/noindex/);
    const html = await res.text();
    expect(html).toMatch(/<meta name="robots" content="noindex/);
    expect(html).toContain('app.example');
    expect(html).toContain('97 / 100');
    expect(html).toContain('92 / 100');
    expect(html).toMatch(/Valid until<\/dt><dd>\d{4}-\d{2}-\d{2}/);
    expect(html).toContain('Scan your own site');
    expect(html).toContain(`/badge/${token}.svg`);
  });

  it('page for an invalid token says so, without echoing it', async () => {
    const res = await get('<script>alert(1)</script>');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('Badge not valid');
    expect(html).not.toContain('<script>alert');
    expect(html).toContain('Scan your own site');
  });
});

describe('scan route issues the badge', () => {
  const report = (host: string, security: number, ai: number | null) => ({
    meta: { scanId: 's', targetUrl: `https://${host}/` },
    summary: { score: security },
    findings: [],
    disclaimers: [],
    ...(ai === null ? {} : { aiReadiness: { score: ai, checks: [], bots: {} } }),
  });

  beforeEach(() => {
    resetQuota();
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.stubEnv('BADGE_HMAC_KEY', KEY);
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it('returns aiReadiness, passes aiScore to scan_finish, and a token for 80/80', async () => {
    const db = resetQuota();
    const host = uniqueSite();
    m.runScan.mockResolvedValue(report(host, 97, 92));
    const r = await callScan({ url: host });
    expect(r.status).toBe(200);
    expect(r.body.report.aiReadiness.score).toBe(92);
    expect(db.calls.finish.at(-1)).toMatchObject({ score: 97, aiScore: 92 });
    const verdict = verifyBadgeToken(r.body.badge.token, Date.now(), KEY);
    expect(verdict).toMatchObject({ ok: true, claims: { h: host, s: 97, a: 92 } });
  });

  it('no badge below 80 on either score, and none without a key; the scan is unaffected', async () => {
    const host = uniqueSite();
    m.runScan.mockResolvedValue(report(host, 79, 95));
    expect((await callScan({ url: host })).body.badge).toBeUndefined();
    const host2 = uniqueSite();
    m.runScan.mockResolvedValue(report(host2, 95, 70));
    expect((await callScan({ url: host2 })).body.badge).toBeUndefined();
    vi.stubEnv('BADGE_HMAC_KEY', '');
    const host3 = uniqueSite();
    m.runScan.mockResolvedValue(report(host3, 99, 99));
    const r = await callScan({ url: host3 });
    expect(r.status).toBe(200);
    expect(r.body.success).toBe(true);
    expect(r.body.badge).toBeUndefined();
  });

  it('a report without aiReadiness (partial scan) records ai_score null and has no badge', async () => {
    const db = resetQuota();
    const host = uniqueSite();
    m.runScan.mockResolvedValue(report(host, 99, null));
    const r = await callScan({ url: host });
    expect(r.body.badge).toBeUndefined();
    expect(db.calls.finish.at(-1)).toMatchObject({ aiScore: null });
  });

  it('a cached report (it stores aiReadiness) returns aiReadiness and a fresh badge', async () => {
    resetQuota();
    const host = uniqueSite();
    m.runScan.mockResolvedValue(report(host, 90, 90));
    const first = await callScan({ url: host }, { viewer: '203.0.113.50:1' });
    const second = await callScan({ url: host }, { viewer: '203.0.113.51:1' });
    expect(second.body.cached).toBe(true);
    expect(second.body.report.aiReadiness.score).toBe(90);
    expect(verifyBadgeToken(second.body.badge.token, Date.now(), KEY).ok).toBe(true);
    expect(first.body.badge.token).toBeTruthy();
    expect(m.runScan).toHaveBeenCalledTimes(1);
  });
});
