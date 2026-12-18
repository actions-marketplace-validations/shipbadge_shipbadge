/** Example-chip prewarm: the daily maintenance run stores fresh reports so a chip click is a free cache hit. */
import { randomBytes } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callScan, resetQuota, uniqueSite } from './helpers/scanRoute';
import type { FakeScanDb } from './helpers/fakeScanDb';
import { setScanDbForTests } from '../lib/server/db';
import { DEFAULT_SCAN_DAILY_LIMIT } from '../lib/limits';
import { getScannerEnv } from '../lib/server/env';
import { MAINTENANCE_BUDGET_MS, prewarmExamples } from '../lib/server/prewarm';
import { hmacQuotaKey } from '../lib/server/quotaKey';
import { SsrfBlockedError } from '../lib/scanner/ssrf';
import {
  EXAMPLE_CACHE_TTL_SEC,
  EXAMPLE_SCAN_URLS,
  cacheTtlSecFor,
  scanCacheKey,
} from '../lib/exampleTargets';
import { EXAMPLE_TARGETS } from '../lib/ui/siteConfig';
import { POST as maintenancePost } from '../app/api/maintenance/route';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const reportFor = (url: string, score = 61) => ({
  meta: { scanId: 's1', targetUrl: url },
  summary: { score },
  findings: [],
  disclaimers: [],
});
const HOUR = 3_600_000;
let db: FakeScanDb;

beforeEach(() => {
  db = resetQuota();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockImplementation(async (u: string) => reportFor(u));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  setScanDbForTests(undefined);
});

describe('example allowlist and cache keys', () => {
  it('lists exactly the example chips on the scanner', () => {
    expect([...EXAMPLE_SCAN_URLS].sort()).toEqual(EXAMPLE_TARGETS.map((t) => t.url).sort());
  });

  it('offers shipbadge.com first, as the passing example', () => {
    expect(EXAMPLE_TARGETS[0]).toEqual({
      url: 'https://shipbadge.com/',
      label: 'shipbadge.com',
      hint: 'Passing',
    });
    expect(scanCacheKey(new URL('https://shipbadge.com/'))).toBe('shipbadge.com');
    expect(cacheTtlSecFor(new URL('https://shipbadge.com/'), 600)).toBe(EXAMPLE_CACHE_TTL_SEC);
  });

  it('caches plain https home pages by host and the http example under its own key', () => {
    expect(scanCacheKey(new URL('https://Example.com/'))).toBe('example.com');
    expect(scanCacheKey(new URL('http://http.badssl.com/'))).toBe('http.badssl.com:http');
    expect(scanCacheKey(new URL('http://other.test/'))).toBeNull();
    expect(scanCacheKey(new URL('https://example.com/a'))).toBeNull();
    expect(scanCacheKey(new URL('https://example.com/?q=1'))).toBeNull();
    expect(scanCacheKey(new URL('https://example.com:8443/'))).toBeNull();
  });

  it('gives example sites the long lifetime and every other site the normal one', () => {
    expect(cacheTtlSecFor(new URL('https://example.com/'), 600)).toBe(EXAMPLE_CACHE_TTL_SEC);
    expect(cacheTtlSecFor(new URL('http://http.badssl.com/'), 600)).toBe(EXAMPLE_CACHE_TTL_SEC);
    expect(cacheTtlSecFor(new URL('https://my-app.dev/'), 600)).toBe(600);
    // A longer configured lifetime is never cut short.
    expect(cacheTtlSecFor(new URL('https://example.com/'), 86_400 * 2)).toBe(86_400 * 2);
    expect(EXAMPLE_CACHE_TTL_SEC).toBeGreaterThan(24 * 3600);
  });
});

describe('prewarmExamples', () => {
  it('scans every example once through begin and finish and stores the reports', async () => {
    const results = await prewarmExamples(getScannerEnv(), db);
    expect(results.map((r) => r.outcome)).toEqual([
      'cached',
      'cached',
      'cached',
      'cached',
      'cached',
    ]);
    expect(m.runScan).toHaveBeenCalledTimes(5);
    expect(m.runScan.mock.calls.every((c) => (c[1] as { mode: string }).mode === 'quick')).toBe(
      true,
    );
    expect(db.calls.begin).toHaveLength(5);
    expect(db.calls.finish).toHaveLength(5);
    expect(db.calls.finish.every((f) => f.status === 200 && !f.refund)).toBe(true);
    expect([...db.cache.keys()].sort()).toEqual([
      'example.com|quick',
      'expired.badssl.com|quick',
      'http.badssl.com:http|quick',
      'self-signed.badssl.com|quick',
      'shipbadge.com|quick',
    ]);
  });

  it('never looks in the cache first (always a fresh scan) and spends no visitor quota', async () => {
    await prewarmExamples(getScannerEnv(), db);
    await prewarmExamples(getScannerEnv(), db);
    expect(m.runScan).toHaveBeenCalledTimes(10);
    expect(db.calls.begin.every((b) => b.cacheTtlSec === 0)).toBe(true);
    const secret = getScannerEnv().QUOTA_HMAC_KEY;
    const own = hmacQuotaKey(secret, 'maintenance|example-prewarm');
    expect([...db.quota.keys()]).toEqual([own]);
    // A visitor at the default limit still has all its scans, and the service counted 10 + the limit.
    vi.stubEnv('SCAN_BURST_MAX', '50'); // the burst limiter is not what this test is about
    const viewer = '203.0.113.9:1111';
    for (let i = 0; i < DEFAULT_SCAN_DAILY_LIMIT; i++) {
      expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
    }
    expect(db.globalScans).toBe(10 + DEFAULT_SCAN_DAILY_LIMIT);
  });

  it('a click on a chip afterwards is a cache hit that spends nothing, even for a viewer at the limit', async () => {
    await prewarmExamples(getScannerEnv(), db);
    const runs = m.runScan.mock.calls.length;
    vi.stubEnv('SCAN_BURST_MAX', '50'); // the burst limiter is not what this test is about
    const viewer = '203.0.113.20:2222';
    for (let i = 0; i < DEFAULT_SCAN_DAILY_LIMIT; i++)
      await callScan({ url: uniqueSite() }, { viewer });
    for (const t of EXAMPLE_TARGETS) {
      const res = await callScan({ url: t.url }, { viewer });
      expect(res.status, t.url).toBe(200);
      expect(res.body.cached, t.url).toBe(true);
    }
    expect(m.runScan.mock.calls.length).toBe(runs + DEFAULT_SCAN_DAILY_LIMIT); // only the unique-site scans above
  });

  it('serves the http example as http and never answers the https site of that name from it', async () => {
    await prewarmExamples(getScannerEnv(), db);
    const http = await callScan({ url: 'http://http.badssl.com/' });
    expect(http.body.cached).toBe(true);
    expect(http.body.report.meta.targetUrl).toBe('http://http.badssl.com/');
    const https = await callScan({ url: 'https://http.badssl.com/' });
    expect(https.body.cached).toBeUndefined();
  });

  it('the example lifetime outlasts the daily run; a normal site still expires after the normal 600 s', async () => {
    const t0 = 1_800_000_000_000;
    db.now = () => t0;
    await prewarmExamples(getScannerEnv(), db);
    const normal = `https://${uniqueSite()}/`;
    await callScan({ url: normal });
    expect(db.calls.begin.at(-1)?.cacheTtlSec).toBe(600);

    db.now = () => t0 + 25 * HOUR;
    expect((await callScan({ url: 'https://example.com/' })).body.cached).toBe(true);
    expect((await callScan({ url: normal })).body.cached).toBeUndefined();
    expect(
      db.calls.begin.find((b) => b.host === 'example.com' && b.cacheTtlSec > 0)?.cacheTtlSec,
    ).toBe(EXAMPLE_CACHE_TTL_SEC);

    db.now = () => t0 + 27 * HOUR;
    expect((await callScan({ url: 'https://example.com/' })).body.cached).toBeUndefined();
  });

  it('a site that disallows the scanner or fails is not cached and the others still are', async () => {
    m.runScan.mockImplementation(async (u: string) => {
      if (u.includes('expired.badssl.com')) throw new SsrfBlockedError('Disallowed by robots.txt');
      if (u.includes('self-signed')) throw new Error('boom');
      return reportFor(u);
    });
    const results = await prewarmExamples(getScannerEnv(), db);
    expect(Object.fromEntries(results.map((r) => [r.host, r.outcome]))).toEqual({
      'expired.badssl.com': 'failed',
      'self-signed.badssl.com': 'failed',
      'http.badssl.com': 'cached',
      'example.com': 'cached',
      'shipbadge.com': 'cached',
    });
    expect([...db.cache.keys()].sort()).toEqual([
      'example.com|quick',
      'http.badssl.com:http|quick',
      'shipbadge.com|quick',
    ]);
    expect(db.calls.finish.filter((f) => f.status === 500)).toHaveLength(2);
  });

  it('respects the service-wide daily cap and skips instead of exceeding it', async () => {
    db.globalScans = getScannerEnv().SCAN_GLOBAL_DAILY_CAP - 2;
    const results = await prewarmExamples(getScannerEnv(), db);
    expect(results.filter((r) => r.outcome === 'cached')).toHaveLength(2);
    expect(results.filter((r) => r.outcome === 'skipped')).toHaveLength(3);
    expect(m.runScan).toHaveBeenCalledTimes(2);
  });

  it('the prewarm identity is capped at 15 scans a day however often maintenance runs', async () => {
    const outcomes: string[][] = [];
    for (let i = 0; i < 5; i++) {
      outcomes.push((await prewarmExamples(getScannerEnv(), db)).map((r) => r.outcome));
    }
    expect(
      outcomes
        .slice(0, 3)
        .flat()
        .every((o) => o === 'cached'),
    ).toBe(true);
    expect(
      outcomes
        .slice(3)
        .flat()
        .every((o) => o === 'skipped'),
    ).toBe(true);
    expect(m.runScan).toHaveBeenCalledTimes(15);
    expect(db.globalScans).toBe(15);
    // The visible cause is the identity's own limit, not the service-wide cap.
    expect(db.calls.begin.every((b) => b.dailyLimit === 15 && b.wideLimit === 15)).toBe(true);
  });

  it('through the endpoint too: a fourth maintenance call the same day scans nothing', async () => {
    const token = process.env.MAINTENANCE_TOKEN as string;
    const call = () =>
      maintenancePost(
        new Request('http://localhost/api/maintenance', {
          method: 'POST',
          headers: { authorization: `Bearer ${token}` },
        }),
      );
    for (let i = 0; i < 3; i++) await call();
    expect(m.runScan).toHaveBeenCalledTimes(15);
    const fourth = await (await call()).json();
    expect(fourth.prewarmed.every((r: { outcome: string }) => r.outcome === 'skipped')).toBe(true);
    expect(m.runScan).toHaveBeenCalledTimes(15);
  });

  it('answers within the budget when a scan hangs, marking it TIMEOUT and keeping the others', async () => {
    vi.useFakeTimers();
    try {
      m.runScan.mockImplementation((u: string) =>
        u.includes('self-signed') ? new Promise(() => {}) : Promise.resolve(reportFor(u)),
      );
      const run = prewarmExamples(getScannerEnv(), db, { totalBudgetMs: 20_000 });
      await vi.advanceTimersByTimeAsync(20_000);
      const results = await run;
      expect(Object.fromEntries(results.map((r) => [r.host, r.code]))).toEqual({
        'expired.badssl.com': 'OK',
        'self-signed.badssl.com': 'TIMEOUT',
        'http.badssl.com': 'OK',
        'example.com': 'OK',
        'shipbadge.com': 'OK',
      });
      expect(db.cache.size).toBe(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it('counts the time the purge already took: with too little left it scans nothing', async () => {
    const slowPurge = Date.now() - (MAINTENANCE_BUDGET_MS - 1000);
    const results = await prewarmExamples(getScannerEnv(), db, { requestStartedAt: slowPurge });
    expect(results.every((r) => r.outcome === 'skipped' && r.code === 'NO_TIME')).toBe(true);
    expect(db.calls.begin).toHaveLength(0);
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('uses the same target validation as the scan route', async () => {
    await prewarmExamples(getScannerEnv(), db);
    expect(m.validate).toHaveBeenCalledTimes(5);
  });
});

describe('badges and the http example', () => {
  it('a perfect-score http example gets no badge, while the same scores over https do', async () => {
    vi.stubEnv('BADGE_HMAC_KEY', randomBytes(48).toString('base64url'));
    m.runScan.mockImplementation(async (u: string) => ({
      ...reportFor(u, 100),
      aiReadiness: { score: 100, checks: [], bots: {} },
    }));
    await prewarmExamples(getScannerEnv(), db);
    const http = await callScan({ url: 'http://http.badssl.com/' });
    expect(http.body.cached).toBe(true);
    expect(http.body.badge).toBeUndefined();
    const https = await callScan({ url: 'https://example.com/' });
    expect(https.body.cached).toBe(true);
    expect(https.body.badge).toBeDefined();
  });
});

describe('POST /api/maintenance runs the prewarm', () => {
  const token = process.env.MAINTENANCE_TOKEN as string;
  const call = () =>
    maintenancePost(
      new Request('http://localhost/api/maintenance', {
        method: 'POST',
        headers: { authorization: `Bearer ${token}` },
      }),
    );

  it('purges, then refreshes the examples, and reports both', async () => {
    const res = await call();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.success).toBe(true);
    expect(db.calls.maintenance).toBe(1);
    expect(body.prewarmed).toHaveLength(5);
    expect(body.prewarmed.every((r: { outcome: string }) => r.outcome === 'cached')).toBe(true);
    expect(db.cache.size).toBe(5);
  });

  it('a wrong token touches neither the database nor any site', async () => {
    const res = await maintenancePost(
      new Request('http://localhost/api/maintenance', {
        method: 'POST',
        headers: { authorization: 'Bearer nope' },
      }),
    );
    expect(res.status).toBe(401);
    expect(m.runScan).not.toHaveBeenCalled();
    expect(db.calls.begin).toHaveLength(0);
  });

  it('still answers 200 with the purge counts when the scans all fail', async () => {
    m.runScan.mockRejectedValue(new Error('network down'));
    const res = await call();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.purged).toBeDefined();
    expect(body.prewarmed.every((r: { outcome: string }) => r.outcome === 'failed')).toBe(true);
  });
});
