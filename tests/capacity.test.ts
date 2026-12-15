/** Per-target daily cap, popular-target caching and the capacity settings, through the scan route. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callScan, resetQuota, uniqueSite } from './helpers/scanRoute';
import type { FakeScanDb } from './helpers/fakeScanDb';
import { DEFAULT_SCAN_DAILY_LIMIT, scanDailyLimitFromEnv, lenientCap } from '../lib/limits';
import { isExampleTarget, scanCacheKey } from '../lib/exampleTargets';
import { DnsNotFoundError } from '../lib/scanner/ssrf';
import { getScannerEnv } from '../lib/server/env';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const REPORT = { meta: { scanId: 's1' }, summary: { score: 88 }, findings: [], disclaimers: [] };
let db: FakeScanDb;

beforeEach(() => {
  db = resetQuota();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
  vi.stubEnv('SCAN_TARGET_DAILY_CAP', '2');
  vi.stubEnv('SCAN_CACHE_TTL_SEC', '1'); // so repeat scans are live, not cached
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

/** A viewer in its own /24 network, so tests do not share the network buckets unless they mean to. */
const net = (n: number) => ({ viewer: `198.51.${n}.7:4000` });
const MIN = 60_000;
/** Move the fake database's clock forward from the real one. */
const at = (ms: number) => {
  const t = Date.now() + ms;
  db.now = () => t;
};
const url = (site: string, path = '/') => `https://${site}${path}`;

describe('per-target daily cap', () => {
  it('serves the latest stored report, marked stale and without a badge, once a target is capped', async () => {
    const site = uniqueSite();
    expect((await callScan({ url: url(site) }, net(1))).status).toBe(200);
    at(5_000);
    expect((await callScan({ url: url(site) }, net(2))).status).toBe(200);
    at(30 * MIN); // the stored report is 30 minutes old: past the 1 s cache, inside the 60-minute rule
    const third = await callScan({ url: url(site) }, net(3));
    expect(third.status).toBe(200);
    expect(third.body).toMatchObject({ success: true, cached: true, stale: true });
    expect(typeof third.body.cachedAt).toBe('string');
    expect(third.body.badge).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(2);
    // the requester's own quota was not spent
    const mine = db.calls.begin.at(-1)!.ipKey;
    expect(db.quota.get(mine)!.scans).toBe(0);
  });

  it('with no stored report it is 429 TARGET_LIMIT with Retry-After to UTC midnight', async () => {
    const site = uniqueSite();
    db.targetScans.set(site, 2);
    db.trickleAt.set(site, Date.now()); // this hour's trickle is used
    const res = await callScan({ url: url(site) }, net(1));
    expect(res.status).toBe(429);
    expect(res.body).toMatchObject({ success: false, code: 'TARGET_LIMIT' });
    expect(res.body.error).toMatch(/today's scan limit/);
    const retry = Number(res.headers.get('retry-after'));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(86_400);
    expect(m.runScan).not.toHaveBeenCalled();
    expect([...db.quota.values()].every((v) => v.scans === 0)).toBe(true);
    expect(db.globalScans).toBe(0);
  });

  it('the trickle: a capped target with an old or missing report lets one live scan per hour through', async () => {
    const site = uniqueSite();
    db.targetScans.set(site, 2);
    const first = await callScan({ url: url(site) }, net(1));
    expect(first.status).toBe(200);
    expect(first.body.stale).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(1);
    // the trickle is used; with that fresh report the next requester gets the cache
    at(5_000);
    expect((await callScan({ url: url(site) }, net(2))).body.cached).toBe(true);
    // an hour later the report is old and the next trickle is allowed again
    at(75 * MIN);
    const next = await callScan({ url: url(site) }, net(3));
    expect(next.body.stale).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(2);
    // ... exactly one: the one after is stale
    at(75 * MIN + 1_000);
    const after = await callScan({ url: url(site) }, net(4));
    expect(after.body.cached === true || after.status === 429).toBe(true);
    expect(m.runScan).toHaveBeenCalledTimes(2);
  });

  it('a path URL (not cached) is capped too, but never answered with a stale home page', async () => {
    const site = uniqueSite();
    db.targetScans.set(site, 2);
    db.trickleAt.set(site, Date.now());
    db.cache.set(`${site}|quick`, { report: REPORT, at: Date.now() - 5 * MIN });
    const res = await callScan({ url: url(site, '/some/path') }, net(1));
    expect(res.status).toBe(429);
    expect(res.body.code).toBe('TARGET_LIMIT');
  });

  it('one network gets at most 3 live scans of a site a day, then the stale report or 429', async () => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '50');
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', '10');
    const site = uniqueSite();
    // four different clients of one /24 (the viewer port makes no difference)
    const viewers = [1, 2, 3, 4].map((i) => `198.51.77.${i}:5000`);
    for (const [k, v] of viewers.slice(0, 3).entries()) {
      at((k + 1) * 10_000); // past the 1 s cache each time
      expect((await callScan({ url: url(site) }, { viewer: v })).status).toBe(200);
    }
    at(30 * MIN);
    const fourth = await callScan({ url: url(site) }, { viewer: viewers[3] });
    expect(fourth.body).toMatchObject({ success: true, cached: true, stale: true });
    expect(db.targetScans.get(site)).toBe(3);
    // another network is unaffected
    at(30 * MIN + 10_000);
    expect((await callScan({ url: url(site) }, net(9))).body.stale).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(4);
  });

  it('a requester at their own limit still gets the stale report of a capped target', async () => {
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', '1');
    const site = uniqueSite();
    await callScan({ url: url(site) }, net(1));
    at(5_000);
    await callScan({ url: url(site) }, net(2));
    // net(3) uses its one scan on another site
    await callScan({ url: url(uniqueSite()) }, net(3));
    at(30 * MIN);
    const res = await callScan({ url: url(site) }, net(3));
    expect(res.body).toMatchObject({ success: true, stale: true });
    // a site that is not capped still reports the client's own limit
    const free = await callScan({ url: url(uniqueSite()) }, net(3));
    expect(free.status).toBe(429);
    expect(free.body.code).toBe('RATE_LIMITED');
  });

  it('only the pre-warmed cacheable example pages are exempt; other paths and ports are capped', async () => {
    await callScan({ url: 'https://example.com/' }, net(1));
    await callScan({ url: 'https://example.com/other' }, net(2));
    await callScan({ url: 'https://example.com:8443/' }, net(3));
    const flags = db.calls.begin.map((b) => [b.host, b.targetExempt]);
    expect(flags).toEqual([
      ['example.com', true],
      ['example.com', false],
      ['example.com', false],
    ]);
  });

  it('example targets are never counted', async () => {
    for (let i = 1; i <= 5; i++) {
      at(i * 5_000);
      expect((await callScan({ url: 'https://example.com/' }, net(i))).status).toBe(200);
    }
    expect(db.targetScans.get('example.com') ?? 0).toBe(0);
  });

  it('http example is keyed host:http and exempt', async () => {
    await callScan({ url: 'http://http.badssl.com/' });
    expect(db.calls.begin.at(-1)).toMatchObject({
      host: 'http.badssl.com:http',
      targetExempt: true,
    });
  });

  it('passes the cap and the popular and stale settings to the database', async () => {
    await callScan({ url: url(uniqueSite()) });
    expect(db.calls.begin[0]).toMatchObject({
      targetCap: 2,
      targetExempt: false,
      popularTtlSec: 3600,
      staleMaxSec: 172_800,
    });
  });

  it('a refunded scan gives the target slot back', async () => {
    const site = uniqueSite();
    m.validate.mockRejectedValueOnce(new DnsNotFoundError(site));
    const res = await callScan({ url: url(site) });
    expect(res.status).toBe(400);
    expect(db.targetScans.get(site)).toBe(0);
  });

  it('a trailing dot and capitals name the same target and the same cache key', async () => {
    const site = uniqueSite();
    await callScan({ url: `https://${site.toUpperCase()}./` }, net(1));
    await callScan({ url: `https://${site}/` }, net(2));
    expect(db.calls.begin.map((b) => b.host)).toEqual([site, site]);
    expect(scanCacheKey(new URL('https://Example.com./'))).toBe('example.com');
    expect(isExampleTarget(new URL('https://example.com./'))).toBe(true);
    expect(scanCacheKey(new URL('http://http.badssl.com./'))).toBe('http.badssl.com:http');
  });

  it('defaults to 20 when the variable is unset or bad', () => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '');
    expect(getScannerEnv().SCAN_TARGET_DAILY_CAP).toBe(20);
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', 'many');
    expect(getScannerEnv().SCAN_TARGET_DAILY_CAP).toBe(20);
  });
});

describe('popular targets keep their report longer', () => {
  beforeEach(() => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '100');
    vi.stubEnv('SCAN_CACHE_TTL_SEC', '600');
  });

  it('after 3 different networks live-scanned it, a 12-minute-old report is still a cache hit', async () => {
    const site = uniqueSite();
    for (const i of [1, 2, 3]) {
      at(-12 * MIN + i * 1000);
      db.cache.delete(`${site}|quick`);
      expect((await callScan({ url: url(site) }, net(i))).body.cached).toBeUndefined();
    }
    at(0);
    const res = await callScan({ url: url(site) }, net(4));
    expect(res.body).toMatchObject({ cached: true });
    expect(res.body.stale).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(3);
  });

  it('one client cannot make a target popular: / and /login, then a rescan after 10 minutes is fresh', async () => {
    const site = uniqueSite();
    const me = net(5);
    at(-12 * MIN);
    await callScan({ url: url(site) }, me);
    await callScan({ url: url(site, '/login') }, me);
    at(0);
    const again = await callScan({ url: url(site) }, me);
    expect(again.status).toBe(200);
    expect(again.body.cached).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(3);
  });

  it('a target scanned fewer than 3 times still expires after 10 minutes', async () => {
    const site = uniqueSite();
    at(-12 * MIN);
    await callScan({ url: url(site) }, net(1));
    at(0);
    expect((await callScan({ url: url(site) }, net(2))).body.cached).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(2);
  });
});

describe('capacity settings are read lazily and never break scanning', () => {
  it.each(['lots', '0', '-3', '1.5', '100001', ''])(
    'SCAN_GLOBAL_DAILY_CAP=%j falls back to 300',
    (v) => {
      vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', v);
      expect(getScannerEnv().SCAN_GLOBAL_DAILY_CAP).toBe(300);
    },
  );

  it('a bad global cap does not stop a scan', async () => {
    vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', 'nonsense');
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', 'nonsense');
    expect((await callScan({ url: url(uniqueSite()) })).status).toBe(200);
    expect(db.calls.begin[0]).toMatchObject({
      globalCap: 300,
      dailyLimit: DEFAULT_SCAN_DAILY_LIMIT,
    });
  });

  it('a bad value is ignored with one warning that names the setting', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', 'warn-me-once');
    getScannerEnv();
    getScannerEnv();
    const lines = warn.mock.calls
      .map((c) => String(c[0]))
      .filter((l) => l.includes('warn-me-once'));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('SCAN_TARGET_DAILY_CAP');
  });

  it('SCAN_GLOBAL_DAILY_CAP and SCAN_IP_DAILY_LIMIT are used', async () => {
    vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', '1500');
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', '7');
    await callScan({ url: url(uniqueSite()) });
    expect(db.calls.begin[0]).toMatchObject({ globalCap: 1500, dailyLimit: 7 });
  });

  it('SCAN_IP_DAILY_LIMIT wins over the older SCAN_DAILY_LIMIT, which still works alone and when it is invalid', () => {
    vi.stubEnv('SCAN_DAILY_LIMIT', '9');
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(9);
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', '4');
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(4);
    expect(scanDailyLimitFromEnv()).toBe(4);
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', 'oops');
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(9);
    expect(scanDailyLimitFromEnv()).toBe(9);
  });

  it('lenientCap falls back outside 1..100000', () => {
    expect(lenientCap('100000', 5)).toBe(100_000);
    expect(lenientCap('100001', 5)).toBe(5);
    expect(lenientCap(undefined, 5)).toBe(5);
    expect(lenientCap(' 12 ', 5)).toBe(12);
  });
});
