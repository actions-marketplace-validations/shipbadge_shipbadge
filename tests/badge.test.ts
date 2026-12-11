import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHmac } from 'node:crypto';
import {
  mintBadgeToken,
  verifyBadgeToken,
  getBadgeKey,
  BADGE_TTL_SEC,
  MAX_TOKEN_LENGTH,
} from '../lib/server/badge';
import { badgeBlockers } from '../lib/badge/eligibility';
import {
  renderBadgeSvg,
  badgeWidth,
  badgeLabel,
  displayHost,
  MAX_HOST_CHARS,
  BADGE_HEIGHT,
} from '../lib/badge/svg';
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
    expect(svg).toContain('aria-label="Shipbadge · agent-ready · AI 92 · Security 97"');
    expect(svg).toContain('<title>Shipbadge · agent-ready · AI 92 · Security 97</title>');
    for (const t of ['Shipbadge', 'agent-ready', 'AI 92 · Security 97'])
      expect(svg).toContain(`>${t}</text>`);
    expect(svg).toContain(
      `width="${badgeWidth({ ai: 92, security: 97 })}" height="${BADGE_HEIGHT}"`,
    );
    expect(svg).not.toMatch(/<script|onload|href=/i);
  });

  it('neutral badge: grey, "Shipbadge · scan your site"', () => {
    const svg = renderBadgeSvg(null);
    expect(svg).toContain('aria-label="Shipbadge · scan your site"');
    expect(svg).toContain('#5b6475');
    expect(badgeLabel(null)).toBe('Shipbadge · scan your site');
  });
});

describe('badge SVG host', () => {
  const widthOf = (svg: string) => Number(/<svg [^>]*width="(\d+)"/.exec(svg)![1]);

  it('shows the host as its own segment and in the accessible name; width follows the text', () => {
    const scores = { ai: 92, security: 97 };
    const withHost = renderBadgeSvg({ ...scores, host: 'example.com' });
    expect(withHost).toContain('>example.com</text>');
    expect(withHost).toContain(
      'aria-label="Shipbadge · agent-ready · AI 92 · Security 97 · example.com"',
    );
    expect(widthOf(withHost)).toBe(badgeWidth({ ...scores, host: 'example.com' }));
    expect(widthOf(withHost)).toBeGreaterThan(widthOf(renderBadgeSvg(scores)));
    expect(widthOf(renderBadgeSvg({ ...scores, host: 'a.io' }))).toBeLessThan(widthOf(withHost));
    // the segments tile exactly the viewBox
    expect(withHost).toContain(`viewBox="0 0 ${widthOf(withHost)} ${BADGE_HEIGHT}"`);
  });

  it('escapes XML metacharacters in a hostile host', () => {
    const svg = renderBadgeSvg({ ai: 90, security: 90, host: `<x>&"'.test` });
    expect(svg).not.toContain('<x>');
    expect(svg).toContain('&#60;x&#62;&#38;&#34;&#39;.test');
    expect(svg).not.toMatch(/<script|onload|href=/i);
    expect(svg.match(/<svg /g)).toHaveLength(1);
  });

  it('truncates a long host with an ellipsis and keeps the badge width sane', () => {
    const host = `${'a'.repeat(60)}.example.com`;
    const svg = renderBadgeSvg({ ai: 90, security: 90, host });
    expect(displayHost(host).length).toBeLessThanOrEqual(MAX_HOST_CHARS);
    expect(displayHost(host).startsWith('\u2026')).toBe(true);
    expect(displayHost(host).endsWith('.example.com')).toBe(true);
    expect(svg).toContain(`>${displayHost(host)}</text>`);
    expect(svg).not.toContain(`>${host}</text>`);
    expect(widthOf(svg)).toBeLessThan(widthOf(renderBadgeSvg({ ai: 90, security: 90 })) + 260);
    // an impersonating host keeps its real registrable domain visible
    const evil = displayHost('www.paypal.com.secure-login-check.evil.io');
    expect(evil.endsWith('secure-login-check.evil.io')).toBe(true);
    expect(evil).toBe('\u2026.com.secure-login-check.evil.io');
    expect(evil).toHaveLength(MAX_HOST_CHARS);
    // the cut never lands mid-label: the text starts at a '.'
    expect(displayHost(`${'x'.repeat(40)}.paypal.com`)).toBe('\u2026.paypal.com');
    // no dot in the kept part: nothing to align to, the plain tail is kept
    expect(displayHost('y'.repeat(60))).toBe(`\u2026${'y'.repeat(MAX_HOST_CHARS - 1)}`);
    // a host exactly at the limit is not cut
    const edge = 'b'.repeat(MAX_HOST_CHARS);
    expect(displayHost(edge)).toBe(edge);
  });

  it('renders a punycode host as stored', () => {
    const svg = renderBadgeSvg({ ai: 90, security: 90, host: 'xn--bcher-kva.example' });
    expect(svg).toContain('>xn--bcher-kva.example</text>');
  });

  it('the neutral badge never shows a host', () => {
    expect(renderBadgeSvg(null)).not.toMatch(/example/);
  });

  it('the verification page image has the same width as the badge route', async () => {
    vi.stubEnv('BADGE_HMAC_KEY', KEY);
    try {
      const { token } = mintBadgeToken('app.example', 97, 92)!;
      const html = await (
        await GET(new Request('http://localhost/'), { params: Promise.resolve({ token }) })
      ).text();
      expect(html).toContain(
        `width="${badgeWidth({ ai: 92, security: 97, host: 'app.example' })}"`,
      );
    } finally {
      vi.unstubAllEnvs();
    }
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
    // the host from the signed token is drawn on the badge
    expect(body).toContain('>app.example</text>');
    expect(body).toContain('Security 97 · app.example"');
  });

  it('an old token (minted before the host was drawn) renders, now with its host', async () => {
    // The token format is unchanged: the host was always signed in as `h`.
    const { token } = mintBadgeToken('legacy.example', 90, 91, Date.now() - 20 * 86_400_000)!;
    const body = await (await get(`${token}.svg`)).text();
    expect(body).toContain('>legacy.example</text>');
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
  const report = (
    host: string,
    security: number,
    ai: number | null,
    over: Record<string, unknown> = {},
  ) => ({
    meta: { scanId: 's', targetUrl: `https://${host}/` },
    summary: { score: security },
    findings: [],
    disclaimers: [],
    ...(ai === null ? {} : { aiReadiness: { score: ai, checks: [], bots: {} } }),
    ...over,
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

  it('S2: no badge with a critical or high finding, whatever the scores', async () => {
    for (const severity of ['critical', 'high']) {
      const host = uniqueSite();
      m.runScan.mockResolvedValue(report(host, 95, 95, { findings: [{ severity }] }));
      const r = await callScan({ url: host });
      expect(r.status).toBe(200);
      expect(r.body.badge).toBeUndefined();
    }
    const host = uniqueSite();
    m.runScan.mockResolvedValue(report(host, 95, 95, { findings: [{ severity: 'medium' }] }));
    expect((await callScan({ url: host })).body.badge).toBeDefined();
  });

  it('S4: no badge for a cross-host redirect, a port, a path or plain http', async () => {
    const host = uniqueSite();
    const cases: Record<string, Record<string, unknown>> = {
      'open redirect': {
        meta: { scanId: 's', targetUrl: `https://${host}/`, scannedUrl: 'https://evil.test/' },
      },
      'port 8080': { meta: { scanId: 's', targetUrl: `https://${host}:8080/` } },
      path: { meta: { scanId: 's', targetUrl: `https://${host}/app` } },
      query: { meta: { scanId: 's', targetUrl: `https://${host}/?a=1` } },
      http: { meta: { scanId: 's', targetUrl: `http://${host}/` } },
    };
    for (const [name, over] of Object.entries(cases)) {
      m.runScan.mockResolvedValue(report(uniqueSite(), 95, 95, over));
      const r = await callScan({ url: host });
      expect(r.body.badge, name).toBeUndefined();
    }
    // Same host after a redirect (http -> https on the same host) is fine.
    const fresh = uniqueSite();
    m.runScan.mockResolvedValue(
      report(fresh, 95, 95, {
        meta: { scanId: 's', targetUrl: `https://${fresh}/`, scannedUrl: `https://${fresh}/home` },
      }),
    );
    expect((await callScan({ url: fresh })).body.badge).toBeDefined();
  });

  it('S5: no badge when the slow-site disclaimer is present or an AI check was skipped for time', async () => {
    const slow = uniqueSite();
    m.runScan.mockResolvedValue(
      report(slow, 95, 95, {
        disclaimers: [
          'The site responded slowly, so some script, source map or path checks were skipped to finish within the scan time limit.',
        ],
      }),
    );
    expect((await callScan({ url: slow })).body.badge).toBeUndefined();

    const skipped = uniqueSite();
    m.runScan.mockResolvedValue(
      report(skipped, 95, 95, {
        aiReadiness: {
          score: 95,
          bots: {},
          checks: [
            {
              status: 'n/a',
              detail: 'Skipped: the scan time limit was reached before this probe.',
            },
          ],
        },
      }),
    );
    expect((await callScan({ url: skipped })).body.badge).toBeUndefined();

    const genuine = uniqueSite();
    m.runScan.mockResolvedValue(
      report(genuine, 95, 95, {
        aiReadiness: {
          score: 95,
          bots: {},
          checks: [
            {
              status: 'n/a',
              detail: 'No agent discovery endpoints found, so this does not apply.',
            },
          ],
        },
      }),
    );
    expect((await callScan({ url: genuine })).body.badge).toBeDefined();
  });
});

describe('token edge cases', () => {
  const longHost = [1, 2, 3, 4].map(() => 'a'.repeat(61)).join('.');

  it('a 253-character host still mints a token that verifies', () => {
    const host = `${longHost}.${'b'.repeat(253 - longHost.length - 1)}`;
    expect(host).toHaveLength(253);
    const t = mintBadgeToken(host, 99, 99, NOW, KEY)!;
    expect(t).not.toBeNull();
    expect(t.token.length).toBeLessThanOrEqual(MAX_TOKEN_LENGTH);
    expect(verifyBadgeToken(t.token, NOW, KEY)).toMatchObject({ ok: true, claims: { h: host } });
  });

  it('mint refuses a token that verify would not accept', () => {
    // Beyond the host limit the regex rejects it too; the point is mint never returns an unverifiable token.
    expect(mintBadgeToken('a'.repeat(300), 99, 99, NOW, KEY)).toBeNull();
  });

  it('only the canonical signature text verifies: one URL per badge', () => {
    const { token } = mintBadgeToken('app.example', 97, 92, NOW, KEY)!;
    const [payload, sig] = token.split('.');
    expect(verifyBadgeToken(token, NOW, KEY).ok).toBe(true);
    // The last base64url character of a 16-byte value has 4 unused bits; flip them.
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(sig.at(-1)!);
    const twin = sig.slice(0, -1) + alphabet[last ^ 1];
    expect(Buffer.from(twin, 'base64url').equals(Buffer.from(sig, 'base64url'))).toBe(true);
    expect(verifyBadgeToken(`${payload}.${twin}`, NOW, KEY)).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
  });
});

describe('badgeBlockers', () => {
  const ok = {
    meta: { targetUrl: 'https://a.test/', scannedUrl: 'https://a.test/' },
    summary: { score: 90 },
    findings: [],
    disclaimers: [],
    aiReadiness: { score: 90, checks: [] },
  };
  it('is empty for an eligible report and names each reason otherwise', () => {
    expect(badgeBlockers(ok)).toEqual([]);
    expect(badgeBlockers({ ...ok, summary: { score: 79 } })).toEqual(['scores']);
    expect(badgeBlockers({ ...ok, findings: [{ severity: 'high' }] })).toEqual(['severity']);
    expect(badgeBlockers({ ...ok, meta: { targetUrl: 'https://a.test/x' } })).toEqual(['not_home']);
    expect(badgeBlockers({ ...ok, disclaimers: ['The site responded slowly'] })).toEqual([
      'skipped',
    ]);
    expect(badgeBlockers({ ...ok, aiReadiness: undefined })).toEqual(['scores']);
  });
});
