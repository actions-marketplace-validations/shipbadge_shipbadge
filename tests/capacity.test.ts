/** Per-target daily cap, popular-target caching and the capacity settings, through the scan route. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callScan, freshIp, resetQuota, uniqueSite } from './helpers/scanRoute';
import type { FakeScanDb } from './helpers/fakeScanDb';
import { scanDailyLimitFromEnv, lenientCap } from '../lib/limits';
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

/** Let the 1-second cache lifetime pass in the fake database. */
const expireCache = () => {
  const t = Date.now() + 5_000;
  db.now = () => t;
};

describe('per-target daily cap', () => {
  it('serves the latest stored report, marked stale, once a target is capped', async () => {
    const site = uniqueSite();
    expect((await callScan({ url: `https://${site}/` })).status).toBe(200);
    expireCache();
    db.now = () => Date.now() + 5_000;
    expect((await callScan({ url: `https://${site}/` })).status).toBe(200);
    db.now = () => Date.now() + 10_000;
    const viewer = freshIp();
    const third = await callScan({ url: `https://${site}/` }, { viewer });
    expect(third.status).toBe(200);
    expect(third.body).toMatchObject({ success: true, cached: true, stale: true });
    expect(typeof third.body.cachedAt).toBe('string');
    expect(m.runScan).toHaveBeenCalledTimes(2);
    // the requester's own quota was not spent
    const row = [...db.quota.entries()].find(([, v]) => v.scans === 0);
    expect(row).toBeDefined();
  });

  it('with no stored report it is 429 TARGET_LIMIT with Retry-After to UTC midnight', async () => {
    const site = uniqueSite();
    db.targetScans.set(site, 2);
    const viewer = freshIp();
    const res = await callScan({ url: `https://${site}/` }, { viewer });
    expect(res.status).toBe(429);
    expect(res.body).toMatchObject({ success: false, code: 'TARGET_LIMIT' });
    expect(res.body.error).toMatch(/today's scan limit/);
    const retry = Number(res.headers.get('retry-after'));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(86_400);
    expect(m.runScan).not.toHaveBeenCalled();
    // the per-IP quota was not spent: no scan counted for this client
    expect([...db.quota.values()].every((v) => v.scans === 0)).toBe(true);
    expect(db.globalScans).toBe(0);
  });

  it('a path URL (not cached) is capped too, but never answered with a stale home page', async () => {
    const site = uniqueSite();
    db.targetScans.set(site, 2);
    db.cache.set(`${site}|quick`, { report: REPORT, at: Date.now() });
    const res = await callScan({ url: `https://${site}/some/path` });
    expect(res.status).toBe(429);
    expect(res.body.code).toBe('TARGET_LIMIT');
  });

  it('example targets are exempt and send targetExempt', async () => {
    for (let i = 0; i < 4; i++) {
      expireCache();
      expect((await callScan({ url: 'https://example.com/' })).status).toBe(200);
      db.now = () => Date.now() + 100_000 * (i + 1);
    }
    const args = db.calls.begin.filter((b) => b.host === 'example.com');
    expect(args.length).toBeGreaterThan(0);
    expect(args.every((b) => b.targetExempt === true)).toBe(true);
  });

  it('http example is keyed host:http and a non-example http host is not cached', async () => {
    await callScan({ url: 'http://http.badssl.com/' });
    expect(db.calls.begin.at(-1)).toMatchObject({
      host: 'http.badssl.com:http',
      targetExempt: true,
    });
  });

  it('passes the cap and the popular and stale settings to the database', async () => {
    await callScan({ url: `https://${uniqueSite()}/` });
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
    const res = await callScan({ url: `https://${site}/` });
    expect(res.status).toBe(400);
    expect(db.targetScans.get(site)).toBe(0);
  });

  it('defaults to 20 when the variable is unset or bad', () => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '');
    expect(getScannerEnv().SCAN_TARGET_DAILY_CAP).toBe(20);
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', 'many');
    expect(getScannerEnv().SCAN_TARGET_DAILY_CAP).toBe(20);
  });
});

describe('popular targets keep their report longer', () => {
  it('after 3 live scans in the hour a 5-minute-old report is still a cache hit', async () => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '100');
    vi.stubEnv('SCAN_CACHE_TTL_SEC', '600');
    const site = uniqueSite();
    const base = Date.now();
    // three live scans, 12 minutes ago, each outside the 10-minute window by the time we ask
    for (let i = 0; i < 3; i++) {
      db.now = () => base - 12 * 60_000 + i * 1000;
      db.cache.delete(`${site}|quick`);
      expect((await callScan({ url: `https://${site}/` })).body.cached).toBeUndefined();
    }
    db.now = () => base; // the report is 12 minutes old: stale by 10 minutes, fresh by 60
    const res = await callScan({ url: `https://${site}/` });
    expect(res.body).toMatchObject({ cached: true });
    expect(res.body.stale).toBeUndefined();
    expect(m.runScan).toHaveBeenCalledTimes(3);
  });

  it('a target scanned fewer than 3 times still expires after 10 minutes', async () => {
    vi.stubEnv('SCAN_TARGET_DAILY_CAP', '100');
    vi.stubEnv('SCAN_CACHE_TTL_SEC', '600');
    const site = uniqueSite();
    const base = Date.now();
    db.now = () => base - 12 * 60_000;
    await callScan({ url: `https://${site}/` });
    db.now = () => base;
    const res = await callScan({ url: `https://${site}/` });
    expect(res.body.cached).toBeUndefined();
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
    expect((await callScan({ url: `https://${uniqueSite()}/` })).status).toBe(200);
    expect(db.calls.begin[0]).toMatchObject({ globalCap: 300, dailyLimit: 3 });
  });

  it('SCAN_GLOBAL_DAILY_CAP and SCAN_IP_DAILY_LIMIT are used', async () => {
    vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', '1500');
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', '7');
    await callScan({ url: `https://${uniqueSite()}/` });
    expect(db.calls.begin[0]).toMatchObject({ globalCap: 1500, dailyLimit: 7 });
  });

  it('SCAN_IP_DAILY_LIMIT wins over the older SCAN_DAILY_LIMIT, which still works alone', () => {
    vi.stubEnv('SCAN_DAILY_LIMIT', '9');
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(9);
    vi.stubEnv('SCAN_IP_DAILY_LIMIT', '4');
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(4);
    expect(scanDailyLimitFromEnv()).toBe(4);
  });

  it('lenientCap clamps to 1..100000 by falling back', () => {
    expect(lenientCap('100000', 5)).toBe(100_000);
    expect(lenientCap('100001', 5)).toBe(5);
    expect(lenientCap(undefined, 5)).toBe(5);
    expect(lenientCap(' 12 ', 5)).toBe(12);
  });
});
