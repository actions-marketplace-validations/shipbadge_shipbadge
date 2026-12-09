import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { hmacQuotaKey, quotaKeyForRequest } from '../lib/server/quotaKey';

const SECRET = 's'.repeat(40);
const h = (init: Record<string, string>) => new Headers(init);

describe('hmacQuotaKey', () => {
  it('is HMAC-SHA256 of the identity, as 64 hex characters', () => {
    const key = hmacQuotaKey(SECRET, '203.0.113.7');
    expect(key).toMatch(/^[0-9a-f]{64}$/);
    expect(key).toBe(createHmac('sha256', SECRET).update('203.0.113.7').digest('hex'));
  });

  it('is stable for one secret, differs between secrets and identities', () => {
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).toBe(hmacQuotaKey(SECRET, '203.0.113.7'));
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).not.toBe(
      hmacQuotaKey('t'.repeat(40), '203.0.113.7'),
    );
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).not.toBe(hmacQuotaKey(SECRET, '203.0.113.8'));
  });

  it('does not contain the address', () => {
    expect(hmacQuotaKey(SECRET, '203.0.113.7')).not.toContain('203');
  });
});

describe('quotaKeyForRequest', () => {
  it('uses the viewer address (port ignored), not forged headers', () => {
    const a = quotaKeyForRequest(SECRET, h({ 'cloudfront-viewer-address': '203.0.113.7:1111' }));
    const b = quotaKeyForRequest(
      SECRET,
      h({
        'cloudfront-viewer-address': '203.0.113.7:2222',
        'x-forwarded-for': '9.9.9.9, 1.1.1.1, 2.2.2.2, 3.3.3.3',
        'true-client-ip': '8.8.8.8',
      }),
    );
    expect(a).toBe(b);
    expect(a).toBe(hmacQuotaKey(SECRET, '203.0.113.7'));
  });

  it('keys an IPv6 client by its /64', () => {
    const a = quotaKeyForRequest(
      SECRET,
      h({ 'cloudfront-viewer-address': '[2001:db8:1:2::1]:443' }),
    );
    const b = quotaKeyForRequest(
      SECRET,
      h({ 'cloudfront-viewer-address': '[2001:db8:1:2:ffff::9]:443' }),
    );
    const c = quotaKeyForRequest(
      SECRET,
      h({ 'cloudfront-viewer-address': '[2001:db8:1:3::1]:443' }),
    );
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });

  it('a request with no usable address shares one "unknown" key (fails closed)', () => {
    expect(quotaKeyForRequest(SECRET, h({}))).toBe(hmacQuotaKey(SECRET, 'unknown'));
    expect(quotaKeyForRequest(SECRET, h({ 'true-client-ip': '5.5.5.5' }))).toBe(
      hmacQuotaKey(SECRET, 'unknown'),
    );
  });
});
