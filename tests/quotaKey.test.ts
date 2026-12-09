import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { hmacQuotaKey, quotaKeysForRequest } from '../lib/server/quotaKey';

const SECRET = 's'.repeat(48);
const h = (init: Record<string, string>) => new Headers(init);
const keys = (init: Record<string, string>) => quotaKeysForRequest(SECRET, h(init));

describe('hmacQuotaKey', () => {
  it('is HMAC-SHA256 of the identity, as 64 hex characters', () => {
    const key = hmacQuotaKey(SECRET, '203.0.113.7');
    expect(key).toMatch(/^[0-9a-f]{64}$/);
    expect(key).toBe(createHmac('sha256', SECRET).update('203.0.113.7').digest('hex'));
  });

  it('is stable for one secret, differs between secrets and identities', () => {
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).toBe(hmacQuotaKey(SECRET, '203.0.113.7'));
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).not.toBe(
      hmacQuotaKey('t'.repeat(48), '203.0.113.7'),
    );
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).not.toBe(hmacQuotaKey(SECRET, '203.0.113.8'));
  });

  it('does not contain the address', () => {
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).not.toContain('203');
  });
});

describe('quotaKeysForRequest', () => {
  it('uses the viewer address (port ignored), not forged headers', () => {
    const a = keys({ 'cloudfront-viewer-address': '203.0.113.7:1111' });
    const b = keys({
      'cloudfront-viewer-address': '203.0.113.7:2222',
      'x-forwarded-for': '9.9.9.9, 1.1.1.1, 2.2.2.2, 3.3.3.3',
      'true-client-ip': '8.8.8.8',
    });
    expect(a).toEqual(b);
    expect(a?.ipKey).toBe(hmacQuotaKey(SECRET, '203.0.113.7'));
  });

  it('keys an unbracketed IPv6 viewer address by its /64', () => {
    const a = keys({ 'cloudfront-viewer-address': '2001:db8:1:2::1:60776' });
    const b = keys({ 'cloudfront-viewer-address': '2001:db8:1:2:ffff::9:443' });
    const c = keys({ 'cloudfront-viewer-address': '2001:db8:1:3::1:60776' });
    expect(a?.ipKey).toBe(b?.ipKey);
    expect(a?.ipKey).not.toBe(c?.ipKey);
  });

  it('the wide key groups an IPv4 /24 and an IPv6 /48, and differs from the per-client key', () => {
    const a = keys({ 'cloudfront-viewer-address': '203.0.113.7:1' });
    const b = keys({ 'cloudfront-viewer-address': '203.0.113.200:1' });
    const c = keys({ 'cloudfront-viewer-address': '203.0.114.7:1' });
    expect(a?.ipKey).not.toBe(b?.ipKey);
    expect(a?.wideKey).toBe(b?.wideKey);
    expect(a?.wideKey).not.toBe(c?.wideKey);
    expect(a?.wideKey).not.toBe(a?.ipKey);
    const v6a = keys({ 'cloudfront-viewer-address': '2001:db8:1:2::1:443' });
    const v6b = keys({ 'cloudfront-viewer-address': '2001:db8:1:ffff::9:443' });
    const v6c = keys({ 'cloudfront-viewer-address': '2001:db8:2:2::1:443' });
    expect(v6a?.ipKey).not.toBe(v6b?.ipKey);
    expect(v6a?.wideKey).toBe(v6b?.wideKey);
    expect(v6a?.wideKey).not.toBe(v6c?.wideKey);
  });

  it('no usable address means no key (the route refuses the request)', () => {
    expect(keys({})).toBeUndefined();
    expect(keys({ 'true-client-ip': '5.5.5.5' })).toBeUndefined();
    expect(
      keys({ 'cloudfront-viewer-address': 'garbage', 'x-forwarded-for': '1.1.1.1, 2.2.2.2' }),
    ).toBeUndefined();
  });

  it('an unparseable viewer address falls back to the 4th-from-end XFF entry', () => {
    const k = keys({
      'cloudfront-viewer-address': 'garbage',
      'x-forwarded-for': 'a, 203.0.113.7, b, c, d',
    });
    expect(k?.ipKey).toBe(hmacQuotaKey(SECRET, '203.0.113.7'));
  });
});
