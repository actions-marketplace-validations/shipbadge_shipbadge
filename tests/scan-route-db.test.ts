/** The scan route's decisions against the (fake) quota database: 429, 503, cache, refunds, fail closed. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callScan, freshIp, resetQuota, uniqueSite } from './helpers/scanRoute';
import { DEFAULT_SCAN_DAILY_LIMIT as LIMIT } from '../lib/limits';
import type { FakeScanDb } from './helpers/fakeScanDb';
import { unavailable } from './helpers/fakeScanDb';
import { DnsNotFoundError } from '../lib/scanner/ssrf';
import { ScanFetchError } from '../lib/scanner/fetchErrors';
import { hmacQuotaKey } from '../lib/server/quotaKey';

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
let log: { mock: { calls: unknown[][] } };
const lines = () =>
  log.mock.calls
    .map((c) => String(c[0]))
    .filter((l) => l.includes('"event":"scan_request"'))
    .map((l) => JSON.parse(l));

beforeEach(() => {
  db = resetQuota();
  log = vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('quota decisions', () => {
  it('the scan after the daily limit from one viewer is 429 RATE_LIMITED with Retry-After; others are unaffected', async () => {
    const opts = { viewer: '203.0.113.7:1111' };
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: uniqueSite() }, opts)).status).toBe(200);
    const fourth = await callScan({ url: uniqueSite() }, opts);
    expect(fourth.status).toBe(429);
    expect(fourth.body).toEqual({
      success: false,
      error: 'Free scan limit reached. Try again tomorrow.',
      code: 'RATE_LIMITED',
    });
    expect(Number(fourth.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(m.runScan).toHaveBeenCalledTimes(LIMIT);
    expect((await callScan({ url: uniqueSite() }, { viewer: '203.0.113.8:1' })).status).toBe(200);
  });

  it('forged X-Forwarded-For / True-Client-IP / port cannot change the bucket', async () => {
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    const viewer = '203.0.113.7:1111';
    for (let i = 0; i < LIMIT; i++) {
      const headers = {
        'x-forwarded-for': `10.0.0.${i}, 1.1.1.1, 2.2.2.2, 3.3.3.3`,
        'true-client-ip': `9.9.9.${i}`,
      };
      expect(
        (await callScan({ url: uniqueSite() }, { viewer: `203.0.113.7:${2000 + i}`, headers }))
          .status,
      ).toBe(200);
    }
    const forged = {
      'x-forwarded-for': '77.77.77.77, 1.1.1.1, 2.2.2.2, 3.3.3.3',
      'true-client-ip': '8.8.8.8',
    };
    expect((await callScan({ url: uniqueSite() }, { viewer, headers: forged })).status).toBe(429);
  });

  it('the database sees only the HMAC key and the hostname, never an address, path or query', async () => {
    await callScan(
      { url: 'https://Secret-Host.test/private/path?token=abc123' },
      { viewer: '203.0.113.99:4444' },
    );
    const a = db.calls.begin[0];
    expect(a.ipKey).toBe(hmacQuotaKey(process.env.QUOTA_HMAC_KEY as string, '203.0.113.99'));
    expect(a.host).toBe('secret-host.test');
    expect(JSON.stringify(db.calls)).not.toMatch(/203\.0\.113|private|token|abc123/);
    expect(JSON.stringify(lines())).not.toMatch(/203\.0\.113|private|abc123/);
  });

  it('the global cap is 503 SCANNER_BUSY', async () => {
    vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', '2');
    expect((await callScan({ url: uniqueSite() })).status).toBe(200);
    expect((await callScan({ url: uniqueSite() })).status).toBe(200);
    const third = await callScan({ url: uniqueSite() });
    expect(third.status).toBe(503);
    expect(third.body.code).toBe('SCANNER_BUSY');
    expect(third.body.reason).toBe('daily_capacity');
    expect(third.headers.get('retry-after')).toBeTruthy();
  });

  it('the request ceiling is 429', async () => {
    vi.stubEnv('SCAN_DAILY_REQUEST_CEILING', '2');
    vi.stubEnv('SCAN_DAILY_LIMIT', '100');
    const opts = { viewer: '203.0.113.40:1' };
    expect((await callScan({ url: uniqueSite() }, opts)).status).toBe(200);
    expect((await callScan({ url: uniqueSite() }, opts)).status).toBe(200);
    expect((await callScan({ url: uniqueSite() }, opts)).status).toBe(429);
  });
});

describe('cache', () => {
  it('a second scan of the same site within the TTL is served from the cache and spends no scan', async () => {
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    const viewer = '203.0.113.50:1';
    const site = `https://${uniqueSite()}/`;
    const first = await callScan({ url: site }, { viewer });
    expect(first.status).toBe(200);
    const again = await callScan({ url: site }, { viewer });
    expect(again.status).toBe(200);
    expect(again.body.report).toEqual({
      ...first.body.report,
      meta: { ...first.body.report.meta, targetUrl: `https://${site.replace('https://', '')}` },
    });
    expect(first.body.cached).toBeUndefined();
    expect(again.body.cached).toBe(true);
    expect(new Date(again.body.cachedAt).toISOString()).toBe(again.body.cachedAt);
    expect(m.runScan).toHaveBeenCalledTimes(1);
    expect(lines().at(-1)).toMatchObject({ status: 200, code: 'CACHE_HIT' });
    // 1 scan spent, not 2: the rest of the allowance still fits, the next does not
    for (let i = 0; i < LIMIT - 1; i++)
      expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(429);
  });

  it('only the plain https home page is cached: a path, query, port or http scan is always fresh', async () => {
    const host = uniqueSite();
    // each call from another network: one network takes at most 3 live scans of one site a day
    let n = 0;
    for (const url of [
      `https://${host}/a`,
      `https://${host}/?q=1`,
      `https://${host}:8443/`,
      `http://${host}/`,
    ]) {
      expect(db.cache.size).toBe(0);
      await callScan({ url }, { viewer: `198.51.${++n}.9:4000` });
      expect(db.cache.size).toBe(0);
      expect(db.calls.begin.at(-1)?.cacheTtlSec).toBe(0);
    }
    await callScan({ url: `https://${host}/` }, { viewer: `198.51.${++n}.9:4000` });
    expect(db.cache.size).toBe(1);
  });

  it('a failed scan caches nothing', async () => {
    m.runScan.mockRejectedValue(new ScanFetchError(504, 'TARGET_TIMEOUT', 'slow'));
    await callScan({ url: `https://${uniqueSite()}/` });
    expect(db.cache.size).toBe(0);
    expect(db.calls.finish.at(-1)).toMatchObject({
      status: 504,
      code: 'TARGET_TIMEOUT',
      refund: false,
      report: null,
    });
  });
});

describe('refunds and outcomes recorded', () => {
  it('a target rejected by DNS (before any fetch) is refunded', async () => {
    m.validate.mockRejectedValue(new DnsNotFoundError());
    const viewer = '203.0.113.60:1';
    const res = await callScan({ url: uniqueSite() }, { viewer });
    expect(res.body.code).toBe('DNS_NOT_FOUND');
    expect(db.calls.finish.at(-1)).toMatchObject({
      refund: true,
      status: 400,
      code: 'DNS_NOT_FOUND',
    });
    m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
    for (let i = 0; i < 3; i++)
      expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
  });

  it('a successful scan records status, score and the cpu and duration it measured', async () => {
    await callScan({ url: `https://${uniqueSite()}/` });
    expect(db.calls.finish.at(-1)).toMatchObject({
      status: 200,
      code: 'OK',
      score: 88,
      refund: false,
    });
    expect(db.calls.finish.at(-1)?.cpuMs).toBeGreaterThanOrEqual(0);
    expect(db.calls.finish.at(-1)?.durationMs).toBeGreaterThanOrEqual(0);
  });

  it('a crash inside the scan is recorded, a JSON 500 is returned', async () => {
    m.runScan.mockRejectedValue(new Error('boom'));
    const res = await callScan({ url: uniqueSite() });
    expect(res.status).toBe(500);
    expect(db.calls.finish.at(-1)).toMatchObject({ status: 500, code: 'SCAN_FAILED' });
  });

  it('a database failure while recording the outcome does not change the answer', async () => {
    const real = db.finish.bind(db);
    db.finish = async () => {
      throw unavailable();
    };
    expect((await callScan({ url: uniqueSite() })).status).toBe(200);
    db.finish = real;
  });
});

describe('fail closed', () => {
  it('a database error or timeout is 503 SCANNER_BUSY, and nothing is scanned', async () => {
    db.failWith = unavailable();
    const res = await callScan({ url: uniqueSite() });
    expect(res.status).toBe(503);
    expect(res.body).toEqual({
      success: false,
      error: expect.any(String),
      code: 'SCANNER_BUSY',
      reason: 'unavailable',
    });
    expect(res.headers.get('retry-after')).toBe('5');
    expect(m.runScan).not.toHaveBeenCalled();
    expect(res.text).not.toMatch(/timed out|scan_begin/);
    expect(lines().at(-1)).toMatchObject({ status: 503, code: 'SCANNER_BUSY' });
  });

  it('with no backend configured at all it is the same 503', async () => {
    const { setScanDbForTests } = await import('../lib/server/db');
    setScanDbForTests(undefined);
    vi.stubEnv('AMPLIFY_BACKEND_URL', '');
    const res = await callScan({ url: uniqueSite() });
    expect(res.status).toBe(503);
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('requests that cannot be scan targets never reach the database', async () => {
    await callScan({ url: 'ftp://nope' });
    await callScan({ url: 'http://10.0.0.1/' });
    await callScan({ url: 'localhost' });
    expect(db.calls.begin).toHaveLength(0);
  });
});

describe('burst limiter in front of the database', () => {
  it('refuses a flood from one key with 429 and no database call', async () => {
    vi.stubEnv('SCAN_BURST_MAX', '3');
    const viewer = freshIp();
    for (let i = 0; i < 3; i++) await callScan({ url: 'ftp://nope' }, { viewer });
    const res = await callScan({ url: uniqueSite() }, { viewer });
    expect(res.status).toBe(429);
    expect(res.headers.get('retry-after')).toBe('10');
    expect(db.calls.begin).toHaveLength(0);
    // another key is not affected
    expect((await callScan({ url: uniqueSite() })).status).toBe(200);
  });
});
