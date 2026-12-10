import { randomBytes } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { sharedBadgeFor } from '../lib/server/sharedBadge';
import { BADGE_TTL_SEC, verifyBadgeToken } from '../lib/server/badge';
import { buildMockScanReport } from '../lib/ui/mockScanReport';
import type { ScanReport } from '../lib/ui/types';

const KEY = randomBytes(48).toString('base64url');

function earned(completedAt: string): ScanReport {
  const r = buildMockScanReport('https://my-app.dev/');
  r.summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, score: 95 };
  r.findings = [];
  r.aiReadiness = { ...r.aiReadiness!, score: 92 };
  r.meta.completedAt = completedAt;
  r.disclaimers = [];
  return r;
}

beforeEach(() => vi.stubEnv('BADGE_HMAC_KEY', KEY));
afterEach(() => vi.unstubAllEnvs());

describe('badge on a shared page', () => {
  const NOW = Date.parse('2027-01-20T00:00:00.000Z');

  it('expires 30 days after the scan, not 30 days after the page is opened', () => {
    const scanned = '2027-01-10T00:00:00.000Z';
    const badge = sharedBadgeFor(earned(scanned), NOW)!;
    expect(badge).toBeTruthy();
    const v = verifyBadgeToken(badge.token, NOW);
    expect(v.ok && v.claims.exp).toBe(Math.floor(Date.parse(scanned) / 1000) + BADGE_TTL_SEC);
    expect(Date.parse(badge.expiresAt)).toBe(Date.parse(scanned) + BADGE_TTL_SEC * 1000);
  });

  it('is absent once the scan is more than 30 days old', () => {
    expect(sharedBadgeFor(earned('2026-12-01T00:00:00.000Z'), NOW)).toBeNull();
  });

  it('is absent for a report that never earned one, or with no key, or an unreadable date', () => {
    const r = earned('2027-01-10T00:00:00.000Z');
    r.summary.high = 1;
    expect(sharedBadgeFor(r, NOW)).toBeNull();
    vi.stubEnv('BADGE_HMAC_KEY', '');
    expect(sharedBadgeFor(earned('2027-01-10T00:00:00.000Z'), NOW)).toBeNull();
    vi.stubEnv('BADGE_HMAC_KEY', KEY);
    expect(sharedBadgeFor(earned('not a date'), NOW)).toBeNull();
  });
});
