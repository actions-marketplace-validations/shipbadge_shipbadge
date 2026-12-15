/** Review fixes for M3: burst message, cache labels, fragments, viewer address, refusal cache, wide bucket. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callScan, freshIp, resetQuota, uniqueSite } from './helpers/scanRoute';
import { DEFAULT_SCAN_DAILY_LIMIT as LIMIT } from '../lib/limits';
import type { FakeScanDb } from './helpers/fakeScanDb';
import { normalizeScanUrl } from '../lib/scanner/scanUrl';
import { allowBurst, resetBurst } from '../lib/server/burst';
import {
  refusalCount,
  refusedSeconds,
  rememberRefusal,
  resetRefusals,
} from '../lib/server/refusal';
import { getMaintenanceToken } from '../lib/server/env';
import { POST as maintenance } from '../app/api/maintenance/route';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const report = (url = 'https://x.test/') => ({
  meta: { scanId: 's1', targetUrl: url, scannedUrl: url },
  summary: { score: 88 },
  findings: [],
  disclaimers: [],
});
let db: FakeScanDb;
let warn: { mock: { calls: unknown[][] } };

beforeEach(() => {
  db = resetQuota();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockImplementation(async (u: string) => report(u));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('T1: the burst limit has its own code and message', () => {
  it('burst 429 is RATE_LIMITED_BURST with a short wait; the daily limit keeps "tomorrow"', async () => {
    vi.stubEnv('SCAN_BURST_MAX', '2');
    const viewer = freshIp();
    await callScan({ url: uniqueSite() }, { viewer });
    await callScan({ url: uniqueSite() }, { viewer });
    const burst = await callScan({ url: uniqueSite() }, { viewer });
    expect(burst.status).toBe(429);
    expect(burst.body).toEqual({
      success: false,
      error: 'Too many requests. Wait a few seconds and try again.',
      code: 'RATE_LIMITED_BURST',
    });
    expect(burst.headers.get('retry-after')).toBe('10');

    vi.unstubAllEnvs();
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    resetBurst();
    const v2 = freshIp();
    for (let i = 0; i < LIMIT; i++) await callScan({ url: uniqueSite() }, { viewer: v2 });
    const daily = await callScan({ url: uniqueSite() }, { viewer: v2 });
    expect(daily.body).toEqual({
      success: false,
      error: 'Free scan limit reached. Try again tomorrow.',
      code: 'RATE_LIMITED',
    });
  });
});

describe('T2: cached reports are labelled', () => {
  it('a cache hit has cached: true and an ISO cachedAt; a fresh scan has neither', async () => {
    const site = `https://${uniqueSite()}/`;
    const fresh = await callScan({ url: site });
    expect(fresh.body.cached).toBeUndefined();
    expect(fresh.body.cachedAt).toBeUndefined();
    const hit = await callScan({ url: site });
    expect(hit.body.cached).toBe(true);
    expect(hit.body.cachedAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    expect(hit.body.success).toBe(true);
  });
});

describe('S1: a fragment cannot poison the cache', () => {
  it('normalizeScanUrl drops the fragment', () => {
    expect(normalizeScanUrl('https://example.com/#<script>x</script>')).toBe(
      'https://example.com/',
    );
    expect(normalizeScanUrl('example.com/page#frag')).toBe('https://example.com/page');
  });

  it('the stored report and the served report both carry the canonical URL', async () => {
    const host = uniqueSite();
    await callScan({ url: `https://${host}/#evil-fragment` });
    const stored = [...db.cache.values()][0].report as { meta: { targetUrl: string } };
    expect(stored.meta.targetUrl).toBe(`https://${host}/`);
    expect(JSON.stringify(stored)).not.toContain('evil-fragment');
    // the scanner was asked for the URL without the fragment
    expect(m.runScan.mock.calls[0][0]).toBe(`https://${host}/`);
    const hit = await callScan({ url: `https://${host}/#another` });
    expect(hit.body.cached).toBe(true);
    expect(hit.body.report.meta.targetUrl).toBe(`https://${host}/`);
  });

  it('a stored report that already names some other URL is rewritten when served', async () => {
    const host = uniqueSite();
    db.cache.set(`${host}|quick`, { report: report('https://attacker.test/#x'), at: Date.now() });
    const hit = await callScan({ url: `https://${host}/` });
    expect(hit.body.report.meta.targetUrl).toBe(`https://${host}/`);
  });
});

describe('S2: viewer address handling in the route', () => {
  it('an unbracketed IPv6 viewer address with a port is bucketed by its /64', async () => {
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    const a = '2001:db8:85a3:1:aaaa:bbbb:cccc:dddd:60776';
    const b = '2001:db8:85a3:1:1111:2222:3333:4444:4443';
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: uniqueSite() }, { viewer: i % 2 ? a : b })).status).toBe(200);
    expect((await callScan({ url: uniqueSite() }, { viewer: a })).status).toBe(429);
    expect(
      (await callScan({ url: uniqueSite() }, { viewer: '2001:db8:85a3:2::1:443' })).status,
    ).toBe(200);
  });

  it('no usable address: 4th-from-end XFF if there is one, else 503 and a warning (no shared bucket)', async () => {
    const ok = await callScan(
      { url: uniqueSite() },
      { viewer: null, headers: { 'x-forwarded-for': 'a, 203.0.113.7, b, c, d' } },
    );
    expect(ok.status).toBe(200);
    expect(db.calls.begin).toHaveLength(1);
    const refused = await callScan(
      { url: uniqueSite() },
      { viewer: null, headers: { 'true-client-ip': '1.2.3.4' } },
    );
    expect(refused.status).toBe(503);
    expect(refused.body.code).toBe('SCANNER_BUSY');
    expect(db.calls.begin).toHaveLength(1);
    expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/scan_no_client_address/);
  });
});

/** A target that can never be served from the cache (not a plain home page), so the refusal cache applies. */
const uncacheable = () => `${uniqueSite()}/page`;

describe('S3: refusal cache and the wide bucket', () => {
  it('once the database says daily limit, later requests from the key never reach it', async () => {
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    const viewer = freshIp();
    for (let i = 0; i < LIMIT; i++) await callScan({ url: uncacheable() }, { viewer });
    const fourth = await callScan({ url: uncacheable() }, { viewer });
    expect(fourth.status).toBe(429);
    const calls = db.calls.begin.length; // one database call per request so far
    expect(calls).toBe(LIMIT + 1);
    resetBurst();
    for (let i = 0; i < 5; i++) {
      const r = await callScan({ url: uncacheable() }, { viewer });
      expect(r.status).toBe(429);
      expect(r.body.code).toBe('RATE_LIMITED');
      expect(Number(r.headers.get('retry-after'))).toBeGreaterThan(0);
    }
    expect(db.calls.begin.length).toBe(calls);
    // another client is unaffected
    expect((await callScan({ url: uncacheable() })).status).toBe(200);
  });

  it('the request ceiling is remembered the same way', async () => {
    vi.stubEnv('SCAN_DAILY_REQUEST_CEILING', '2');
    vi.stubEnv('SCAN_DAILY_LIMIT', '100');
    const viewer = freshIp();
    await callScan({ url: uncacheable() }, { viewer });
    await callScan({ url: uncacheable() }, { viewer });
    expect((await callScan({ url: uncacheable() }, { viewer })).status).toBe(429);
    const calls = db.calls.begin.length;
    expect((await callScan({ url: uncacheable() }, { viewer })).status).toBe(429);
    expect(db.calls.begin.length).toBe(calls);
  });

  it('a global-cap refusal is not remembered per key (it can clear for everyone)', async () => {
    vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', '1');
    await callScan({ url: uniqueSite() });
    const viewer = freshIp();
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(503);
    expect(refusedSeconds('anything')).toBe(0);
    vi.unstubAllEnvs();
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
  });

  it('refusals expire, and the table is bounded (oldest evicted)', () => {
    resetRefusals();
    rememberRefusal('k1', 2, 1_000);
    expect(refusedSeconds('k1', 1_500)).toBe(2);
    expect(refusedSeconds('k1', 3_001)).toBe(0);
    for (let i = 0; i < 10_050; i++) rememberRefusal(`key-${i}`, 3600, 1_000);
    expect(refusalCount()).toBe(10_000);
    expect(refusedSeconds('key-0', 2_000)).toBe(0); // evicted
    expect(refusedSeconds('key-10049', 2_000)).toBeGreaterThan(0);
    rememberRefusal('big', 10 * 86_400, 0);
    expect(refusedSeconds('big', 1)).toBeLessThanOrEqual(86_400);
  });

  it('a whole network (IPv4 /24) shares the wider limit', async () => {
    vi.stubEnv('SCAN_DAILY_LIMIT_WIDE', '4');
    for (let i = 1; i <= 4; i++) {
      expect(
        (await callScan({ url: uniqueSite() }, { viewer: `203.0.113.${i}:1000` })).status,
      ).toBe(200);
    }
    const fifth = await callScan({ url: uniqueSite() }, { viewer: '203.0.113.5:1000' });
    expect(fifth.status).toBe(429);
    expect(fifth.body.code).toBe('RATE_LIMITED');
    expect((await callScan({ url: uniqueSite() }, { viewer: '203.0.114.1:1000' })).status).toBe(
      200,
    );
  });
});

describe('L1: the burst limiter evicts instead of refusing when full', () => {
  it('a new key is always tracked, the oldest one is forgotten', () => {
    resetBurst();
    const now = 1_000_000;
    for (let i = 0; i < 10_000; i++) expect(allowBurst(`k${i}`, 1, 10, now)).toBe(true);
    expect(allowBurst('new-key', 1, 10, now)).toBe(true); // table full: k0 evicted, new key tracked
    expect(allowBurst('new-key', 1, 10, now)).toBe(false); // and it is limited
    expect(allowBurst('k0', 1, 10, now)).toBe(true); // forgotten: counts as new
    expect(allowBurst('k9999', 1, 10, now)).toBe(false); // still tracked
  });
});

describe('L5: the maintenance token only affects the maintenance endpoint', () => {
  const call = (token: string) =>
    maintenance(
      new Request('http://localhost/api/maintenance', {
        method: 'POST',
        headers: { authorization: `Bearer ${token}` },
      }),
    );

  it.each([
    ['', 'missing'],
    ['short-token', 'too short'],
  ])('a %j token (%s): scans still work, maintenance is closed', async (value) => {
    vi.stubEnv('MAINTENANCE_TOKEN', value);
    expect(getMaintenanceToken()).toBeUndefined();
    expect((await callScan({ url: uniqueSite() })).status).toBe(200);
    expect((await call(value || 'x')).status).toBe(401);
    expect(db.calls.maintenance).toBe(0);
  });

  it('a 48+ character token is accepted, a 47 character one is not', () => {
    expect(getMaintenanceToken({ MAINTENANCE_TOKEN: 'a'.repeat(48) } as never)).toBe(
      'a'.repeat(48),
    );
    expect(getMaintenanceToken({ MAINTENANCE_TOKEN: 'a'.repeat(47) } as never)).toBeUndefined();
  });

  it('a short QUOTA_HMAC_KEY is a configuration error: a JSON 500, no database call', async () => {
    vi.stubEnv('QUOTA_HMAC_KEY', 'x'.repeat(47));
    const res = await callScan({ url: uniqueSite() });
    expect(res.status).toBe(500);
    expect(res.body.code).toBe('SCAN_FAILED');
    expect(db.calls.begin).toHaveLength(0);
  });
});

describe('refusal cache never blocks answers that cost no scan', () => {
  const exhaust = async (viewer: string) => {
    vi.stubEnv('SCAN_DAILY_LIMIT', '1');
    await callScan({ url: uniqueSite() }, { viewer }); // spends the only scan
    const refused = await callScan({ url: uniqueSite() }, { viewer });
    expect(refused.status).toBe(429); // the database says daily_limit and it is remembered
    resetBurst();
  };

  it('a cached site is still answered (200, cached) after a remembered daily limit', async () => {
    const viewer = freshIp();
    const cachedSite = uniqueSite();
    await callScan({ url: cachedSite }); // another client scans it: now cached
    await exhaust(viewer);
    const res = await callScan({ url: cachedSite }, { viewer });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, cached: true });
  });

  it('a capped target with a stored report answers 200 stale after a remembered daily limit', async () => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '1');
    vi.stubEnv('SCAN_CACHE_TTL_SEC', '1'); // cache lifetime is over, the stored report is only stale
    const site = uniqueSite();
    await callScan({ url: site }, { viewer: '198.51.1.7:4000' }); // takes the one slot, stores a report
    const t = Date.now() + 5_000;
    db.now = () => t;
    const viewer = freshIp();
    await exhaust(viewer);
    const res = await callScan({ url: site }, { viewer });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, cached: true, stale: true });
  });

  it('an uncacheable target is still refused from memory without a database call', async () => {
    const viewer = freshIp();
    await exhaust(viewer);
    const calls = db.calls.begin.length;
    const res = await callScan({ url: uncacheable() }, { viewer });
    expect(res.status).toBe(429);
    expect(res.body.code).toBe('RATE_LIMITED');
    expect(db.calls.begin.length).toBe(calls);
  });
});

describe('refusal reasons and the opportunistic abandoned-scan release', () => {
  it('a remembered request ceiling blocks cacheable targets too, without a database call', async () => {
    vi.stubEnv('SCAN_DAILY_REQUEST_CEILING', '1');
    const viewer = freshIp();
    await callScan({ url: uniqueSite() }, { viewer });
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(429); // ceiling, remembered
    resetBurst();
    const calls = db.calls.begin.length;
    const cached = await callScan({ url: uniqueSite() }, { viewer });
    expect(cached.status).toBe(429);
    expect(cached.body.code).toBe('RATE_LIMITED');
    expect(db.calls.begin.length).toBe(calls);
  });

  it('a remembered daily limit lets a cacheable target reach the database', async () => {
    vi.stubEnv('SCAN_DAILY_LIMIT', '1');
    const viewer = freshIp();
    await callScan({ url: uniqueSite() }, { viewer });
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(429);
    resetBurst();
    const calls = db.calls.begin.length;
    await callScan({ url: uniqueSite() }, { viewer });
    expect(db.calls.begin.length).toBe(calls + 1);
  });

  it('a refused client sending an invalid URL gets 400 with no database call', async () => {
    vi.stubEnv('SCAN_DAILY_LIMIT', '1');
    const viewer = freshIp();
    await callScan({ url: uniqueSite() }, { viewer });
    await callScan({ url: uniqueSite() }, { viewer });
    resetBurst();
    const calls = db.calls.begin.length;
    const res = await callScan({ url: 'http://127.0.0.1/' }, { viewer });
    expect(res.status).toBe(400);
    expect(db.calls.begin.length).toBe(calls);
  });

  it('about 2% of requests free one abandoned scan, as a separate call', async () => {
    const random = vi.spyOn(Math, 'random').mockReturnValue(0.5);
    await callScan({ url: uniqueSite() });
    expect(db.calls.releaseAbandoned).toBe(0);
    random.mockReturnValue(0.01);
    const res = await callScan({ url: uniqueSite() });
    expect(res.status).toBe(200);
    await vi.waitFor(() => expect(db.calls.releaseAbandoned).toBe(1)); // none abandoned: stops at once
    expect(db.calls.begin).toHaveLength(2); // the release never went through begin
  });

  it('one trigger frees up to 5 abandoned scans, each its own call, and stops when none is left', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0.01);
    db.abandoned = 12;
    await callScan({ url: uniqueSite() });
    await vi.waitFor(() => expect(db.calls.releaseAbandoned).toBe(5));
    expect(db.abandoned).toBe(7);
    db.abandoned = 2;
    await callScan({ url: uniqueSite() });
    await vi.waitFor(() => expect(db.calls.releaseAbandoned).toBe(8)); // 2 freed, the third finds none
    expect(db.abandoned).toBe(0);
  });

  it('a failing release changes nothing about the response', async () => {
    vi.spyOn(Math, 'random').mockReturnValue(0.01);
    db.releaseAbandoned = async () => {
      db.calls.releaseAbandoned += 1;
      throw new Error('db blip');
    };
    const res = await callScan({ url: uniqueSite() });
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(db.calls.releaseAbandoned).toBe(1);
  });
});
