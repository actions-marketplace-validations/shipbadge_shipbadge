/** The scan route's in-memory quota: 3 scans per IP per day, a request ceiling, a global cap, forged headers. */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { callScan, resetQuota } from './helpers/scanRoute';
import {
  MAX_QUOTA_KEYS,
  beginScan,
  refundScan,
  secondsUntilUtcMidnight,
  trackedKeys,
  utcDay,
} from '../lib/server/quota';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const REPORT = { meta: { scanId: 's1' }, summary: { score: 90 }, findings: [], disclaimers: [] };
const body = { url: 'https://ok.test' };

beforeEach(() => {
  resetQuota();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('per-IP daily quota', () => {
  it('the 4th scan from one viewer address is 429 RATE_LIMITED with Retry-After', async () => {
    const opts = { viewer: '203.0.113.7:1111' };
    for (let i = 0; i < 3; i++) expect((await callScan(body, opts)).status).toBe(200);
    const fourth = await callScan(body, opts);
    expect(fourth.status).toBe(429);
    expect(fourth.body).toEqual({
      success: false,
      error: 'Free scan limit reached. Try again tomorrow.',
      code: 'RATE_LIMITED',
    });
    expect(Number(fourth.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(m.runScan).toHaveBeenCalledTimes(3);
  });

  it('another address is not affected, and the port does not matter', async () => {
    for (let i = 0; i < 3; i++) await callScan(body, { viewer: '203.0.113.7:1111' });
    expect((await callScan(body, { viewer: '203.0.113.7:2222' })).status).toBe(429);
    expect((await callScan(body, { viewer: '203.0.113.8:1111' })).status).toBe(200);
  });

  it('forged X-Forwarded-For / True-Client-IP cannot change the bucket', async () => {
    const viewer = '203.0.113.7:1111';
    for (let i = 0; i < 3; i++) {
      const forged = {
        'x-forwarded-for': `10.0.0.${i}, 10.0.0.${i + 1}, 10.0.0.2, 10.0.0.3`,
        'true-client-ip': `9.9.9.${i}`,
      };
      expect((await callScan(body, { viewer, headers: forged })).status).toBe(200);
    }
    const forgedAgain = {
      'x-forwarded-for': '77.77.77.77, 1.1.1.1, 2.2.2.2, 3.3.3.3',
      'true-client-ip': '8.8.8.8',
    };
    expect((await callScan(body, { viewer, headers: forgedAgain })).status).toBe(429);
  });

  it('IPv6 addresses inside one /64 share a bucket', async () => {
    for (let i = 0; i < 3; i++) await callScan(body, { viewer: `[2001:db8:1:2::${i + 1}]:443` });
    expect((await callScan(body, { viewer: '[2001:db8:1:2:ffff::9]:443' })).status).toBe(429);
  });

  it('a request ceiling stops refunded rejections from being free forever', async () => {
    vi.stubEnv('SCAN_DAILY_REQUEST_CEILING', '5');
    const opts = { viewer: '203.0.113.9:1' };
    for (let i = 0; i < 5; i++)
      expect((await callScan({ url: 'ftp://nope' }, opts)).status).toBe(400);
    expect((await callScan({ url: 'ftp://nope' }, opts)).status).toBe(429);
  });

  it('the global daily cap returns 503 SCANNER_BUSY', async () => {
    vi.stubEnv('SCAN_GLOBAL_DAILY_CAP', '2');
    expect((await callScan(body, { viewer: '203.0.113.1:1' })).status).toBe(200);
    expect((await callScan(body, { viewer: '203.0.113.2:1' })).status).toBe(200);
    const third = await callScan(body, { viewer: '203.0.113.3:1' });
    expect(third.status).toBe(503);
    expect(third.body.code).toBe('SCANNER_BUSY');
  });
});

describe('table full over HTTP', () => {
  it('answers 503 SCANNER_BUSY with Retry-After', async () => {
    const wide = { dailyLimit: 3, requestCeiling: 30, globalCap: MAX_QUOTA_KEYS * 2 };
    for (let i = 0; i < MAX_QUOTA_KEYS; i++) beginScan(`ip-${i}`, wide);
    const res = await callScan(body, { viewer: '203.0.113.200:1' });
    expect(res.status).toBe(503);
    expect(res.body.code).toBe('SCANNER_BUSY');
    expect(res.headers.get('retry-after')).toBeTruthy();
    expect(m.runScan).not.toHaveBeenCalled();
  });
});

describe('quota unit', () => {
  const limits = { dailyLimit: 3, requestCeiling: 30, globalCap: 300 };
  it('refund gives the slot back and the day rolls over at UTC midnight', () => {
    const t = Date.UTC(2026, 11, 9, 12, 0, 0);
    const first = beginScan('k', limits, t);
    expect(first.ok).toBe(true);
    if (first.ok) refundScan(first.ticket);
    for (let i = 0; i < 3; i++) expect(beginScan('k', limits, t).ok).toBe(true);
    expect(beginScan('k', limits, t).ok).toBe(false);
    expect(beginScan('k', limits, t + 24 * 3600_000).ok).toBe(true);
    expect(utcDay(t)).toBe('2026-12-09');
    expect(secondsUntilUtcMidnight(t)).toBe(12 * 3600);
  });
});

describe('quota table hygiene', () => {
  const limits = { dailyLimit: 3, requestCeiling: 5, globalCap: 300 };
  const t = Date.UTC(2026, 11, 9, 12, 0, 0);

  it('prunes only when the UTC day changes, not on every request', () => {
    beginScan('a', limits, t);
    beginScan('b', limits, t + 1000);
    beginScan('c', limits, t + 3600_000);
    expect(trackedKeys()).toBe(3); // same day: nothing dropped
    beginScan('d', limits, t + 12 * 3600_000 + 1000); // next UTC day
    expect(trackedKeys()).toBe(1);
  });

  it('a refused request stores no row for a new key (global cap)', () => {
    const tight = { ...limits, globalCap: 1 };
    expect(beginScan('first', tight, t).ok).toBe(true);
    expect(beginScan('second', tight, t).ok).toBe(false);
    expect(trackedKeys()).toBe(1);
  });

  it('a refused request from a known key only raises its request count', () => {
    for (let i = 0; i < 3; i++) beginScan('k', limits, t);
    expect(beginScan('k', limits, t)).toMatchObject({ ok: false, reason: 'DAILY_LIMIT' });
    expect(beginScan('k', limits, t)).toMatchObject({ ok: false, reason: 'DAILY_LIMIT' });
    expect(beginScan('k', limits, t)).toMatchObject({ ok: false, reason: 'REQUEST_CEILING' }); // 6th > 5
    expect(trackedKeys()).toBe(1);
  });

  it('caps the table: a new key beyond the limit is refused, known keys keep working', () => {
    const wide = { dailyLimit: 3, requestCeiling: 30, globalCap: MAX_QUOTA_KEYS * 2 };
    for (let i = 0; i < MAX_QUOTA_KEYS; i++) beginScan(`ip-${i}`, wide, t);
    expect(trackedKeys()).toBe(MAX_QUOTA_KEYS);
    expect(beginScan('new-ip', wide, t)).toMatchObject({ ok: false, reason: 'TABLE_FULL' });
    expect(trackedKeys()).toBe(MAX_QUOTA_KEYS);
    expect(beginScan('ip-0', wide, t).ok).toBe(true);
    // the next UTC day starts empty again
    expect(beginScan('new-ip', wide, t + 24 * 3600_000).ok).toBe(true);
  });
});

describe('forged request shape', () => {
  it('a missing viewer header shares the "unknown" bucket (fails closed, never per-claim)', async () => {
    for (let i = 0; i < 3; i++) expect((await callScan(body, { viewer: null })).status).toBe(200);
    const forged = { 'x-forwarded-for': '1.1.1.1, 2.2.2.2', 'true-client-ip': '5.5.5.5' };
    expect((await callScan(body, { viewer: null, headers: forged })).status).toBe(429);
  });
});
