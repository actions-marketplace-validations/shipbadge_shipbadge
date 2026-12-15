import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_SCAN_DAILY_LIMIT, freeScansLabel, scanDailyLimitFromEnv } from '../lib/limits';
import { FREE_SCANS_LABEL } from '../lib/ui/siteConfig';
import { getScannerEnv } from '../lib/server/env';
import { GET as capabilities } from '../app/api/capabilities/route';

afterEach(() => vi.unstubAllEnvs());

describe('free-scan limit copy follows SCAN_DAILY_LIMIT', () => {
  it('defaults to 10 everywhere, from one constant', () => {
    expect(DEFAULT_SCAN_DAILY_LIMIT).toBe(10);
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(DEFAULT_SCAN_DAILY_LIMIT);
    expect(FREE_SCANS_LABEL).toBe('10 free scans a day');
  });

  it('formats the label for any limit', () => {
    expect(freeScansLabel(7)).toBe('7 free scans a day');
    expect(freeScansLabel(1)).toBe('1 free scan a day');
  });

  it.each([
    ['7', 7],
    [' 25 ', 25],
    ['', DEFAULT_SCAN_DAILY_LIMIT],
    [undefined, DEFAULT_SCAN_DAILY_LIMIT],
    ['0', DEFAULT_SCAN_DAILY_LIMIT],
    ['-2', DEFAULT_SCAN_DAILY_LIMIT],
    ['2.5', DEFAULT_SCAN_DAILY_LIMIT],
    ['abc', DEFAULT_SCAN_DAILY_LIMIT],
    ['1000001', DEFAULT_SCAN_DAILY_LIMIT],
  ])('reads %j as %i', (raw, expected) => {
    expect(scanDailyLimitFromEnv(raw)).toBe(expected);
  });

  it('the capabilities endpoint reports the live limit, so the pages can show it', async () => {
    expect((await capabilities().json()).pricing.freeQuick).toMatchObject({
      limit: '10 scans per day per IP',
      dailyScansPerIp: 10,
    });
    expect((await capabilities()).headers.get('cache-control')).toBe(
      'public, s-maxage=300, stale-while-revalidate=86400',
    );
    vi.stubEnv('SCAN_DAILY_LIMIT', '20');
    expect(getScannerEnv().SCAN_DAILY_LIMIT).toBe(20);
    expect((await capabilities().json()).pricing.freeQuick).toMatchObject({
      limit: '20 scans per day per IP',
      dailyScansPerIp: 20,
    });
  });
});
