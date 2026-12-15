import { describe, it, expect } from 'vitest';
import {
  clientQuotaKey,
  forwardedHopCount,
  parseViewerAddress,
  wideIdentity,
  normalizeIp,
  quotaIdentity,
  resolveClientAddress,
  resolveClientIp,
} from '../lib/server/clientIp';

const h = (init: Record<string, string>) => new Headers(init);

describe('normalizeIp', () => {
  it.each([
    ['203.0.113.7', '203.0.113.7'],
    ['203.0.113.7:51234', '203.0.113.7'],
    ['[2001:db8::1]:443', '2001:db8::1'],
    ['2001:db8::1', '2001:db8::1'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['  203.0.113.7  ', '203.0.113.7'],
  ])('%s -> %s', (input, expected) => {
    expect(normalizeIp(input)).toBe(expected);
  });

  it.each(['', 'garbage', '999.1.1.1', 'a, b', '203.0.113.7, 198.51.100.1', null, undefined])(
    'rejects %j',
    (input) => {
      expect(normalizeIp(input as string | null | undefined)).toBeUndefined();
    },
  );
});

describe('quotaIdentity', () => {
  it('keeps an IPv4 address as is', () => {
    expect(quotaIdentity('203.0.113.7')).toBe('203.0.113.7');
  });
  it('reduces IPv6 to its /64: addresses in one /64 share a bucket, another /64 does not', () => {
    const a = quotaIdentity('2001:db8:1:2:aaaa:bbbb:cccc:dddd');
    expect(quotaIdentity('2001:db8:1:2::1')).toBe(a);
    expect(quotaIdentity('2001:0db8:0001:0002:ffff:ffff:ffff:ffff')).toBe(a);
    expect(quotaIdentity('2001:db8:1:3::1')).not.toBe(a);
  });
  it('handles compressed forms', () => {
    expect(quotaIdentity('2001:db8::1')).toBe(quotaIdentity('2001:db8:0:0:5:6:7:8'));
    expect(quotaIdentity('::1')).toBe('0:0:0:0::/64');
  });
});

describe('resolveClientIp', () => {
  it('uses CloudFront-Viewer-Address with the port stripped', () => {
    expect(resolveClientIp(h({ 'cloudfront-viewer-address': '203.0.113.7:51234' }))).toBe(
      '203.0.113.7',
    );
    expect(resolveClientIp(h({ 'cloudfront-viewer-address': '[2001:db8::1]:443' }))).toBe(
      '2001:db8::1',
    );
  });

  it('forged X-Forwarded-For and True-Client-IP never override the viewer address', () => {
    const real = h({
      'cloudfront-viewer-address': '203.0.113.7:51234',
      'x-forwarded-for': '1.1.1.1, 2.2.2.2, 3.3.3.3, 4.4.4.4',
      'true-client-ip': '9.9.9.9',
    });
    expect(resolveClientIp(real)).toBe('203.0.113.7');
  });

  it('with no viewer header: the XFF entry 4th from the end, not the leftmost', () => {
    // A client-forged leftmost value, then 4 hops appended by the platform.
    const xff = '6.6.6.6, 203.0.113.7, 10.0.0.1, 10.0.0.2, 10.0.0.3';
    expect(resolveClientIp(h({ 'x-forwarded-for': xff }))).toBe('203.0.113.7');
    // Forged extra left entries do not move the 4th-from-end position.
    expect(resolveClientIp(h({ 'x-forwarded-for': `7.7.7.7, 8.8.8.8, ${xff}` }))).toBe(
      '203.0.113.7',
    );
  });

  it('exactly 4 entries: the first of them is the client', () => {
    expect(
      resolveClientIp(h({ 'x-forwarded-for': '203.0.113.7, 10.0.0.1, 10.0.0.2, 10.0.0.3' })),
    ).toBe('203.0.113.7');
  });

  it('fewer than 4 XFF entries, True-Client-IP alone, or nothing: no address', () => {
    expect(resolveClientIp(h({ 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 3.3.3.3' }))).toBeUndefined();
    expect(resolveClientIp(h({ 'true-client-ip': '9.9.9.9' }))).toBeUndefined();
    expect(resolveClientIp(h({}))).toBeUndefined();
  });

  it('a malformed viewer header falls through to XFF; a malformed XFF slot gives nothing', () => {
    expect(
      resolveClientIp(
        h({
          'cloudfront-viewer-address': 'nonsense',
          'x-forwarded-for': 'a, 203.0.113.7, b, c, d',
        }),
      ),
    ).toBe('203.0.113.7');
    expect(resolveClientIp(h({ 'x-forwarded-for': 'a, b, c, d' }))).toBeUndefined();
  });
});

describe('clientQuotaKey', () => {
  it('is the /64 for IPv6 viewers and undefined when nothing resolves', () => {
    expect(clientQuotaKey(h({ 'cloudfront-viewer-address': '[2001:db8:1:2:3:4:5:6]:443' }))).toBe(
      '2001:db8:1:2::/64',
    );
    expect(clientQuotaKey(h({}))).toBeUndefined();
  });
});

describe('parseViewerAddress (the real CloudFront-Viewer-Address format)', () => {
  it.each([
    ['203.0.113.7:51234', '203.0.113.7'],
    ['2001:db8:85a3::8a2e:370:7334:60776', '2001:db8:85a3::8a2e:370:7334'],
    ['2001:db8::a:b:c:d:4443', '2001:db8::a:b:c:d'],
    ['2001:db8::1:443', '2001:db8::1'],
    ['[2001:db8::1]:443', '2001:db8::1'],
    ['2001:db8::1', '2001:db8::1'],
    ['::ffff:203.0.113.7:5555', '203.0.113.7'],
  ])('%s -> %s', (input, expected) => {
    expect(parseViewerAddress(input)).toBe(expected);
  });

  it.each(['', 'garbage', ':60776', null, undefined])('rejects %j', (input) => {
    expect(parseViewerAddress(input as string | null | undefined)).toBeUndefined();
  });

  it('puts an unbracketed IPv6 viewer into the right /64', () => {
    const a = resolveClientIp(
      h({ 'cloudfront-viewer-address': '2001:db8:85a3:1:aaaa:bbbb:cccc:dddd:60776' }),
    );
    const b = resolveClientIp(
      h({ 'cloudfront-viewer-address': '2001:db8:85a3:1:1111:2222:3333:4444:4443' }),
    );
    const c = resolveClientIp(
      h({ 'cloudfront-viewer-address': '2001:db8:85a3:2:1111:2222:3333:4444:4443' }),
    );
    expect(quotaIdentity(a as string)).toBe('2001:db8:85a3:1::/64');
    expect(quotaIdentity(b as string)).toBe('2001:db8:85a3:1::/64');
    expect(quotaIdentity(c as string)).toBe('2001:db8:85a3:2::/64');
  });
});

describe('wideIdentity', () => {
  it('is the IPv4 /24 or the IPv6 /48', () => {
    expect(wideIdentity('203.0.113.7')).toBe('v4/24:203.0.113');
    expect(wideIdentity('2001:db8:85a3:1:2:3:4:5')).toBe('v6/48:2001:db8:85a3');
  });
});

describe('internal addresses are never the client (the limit would follow a proxy hop)', () => {
  it.each(['10.0.0.5:443', '127.0.0.1:1', '192.168.1.2:80', '100.64.0.9:5', '[fd00::1]:443'])(
    'a viewer address %s is not trusted: the X-Forwarded-For client slot is used instead',
    (viewer) => {
      const xff = '203.0.113.7, 10.0.0.1, 10.0.0.2, 10.0.0.3';
      expect(resolveClientAddress(h({ 'cloudfront-viewer-address': viewer }))).toBeUndefined();
      expect(
        resolveClientAddress(h({ 'cloudfront-viewer-address': viewer, 'x-forwarded-for': xff })),
      ).toEqual({ ip: '203.0.113.7', source: 'xff' });
    },
  );

  it('an internal address in the X-Forwarded-For client slot gives no address', () => {
    expect(
      resolveClientIp(
        h({ 'x-forwarded-for': '203.0.113.7, 10.1.2.3, 10.0.0.1, 10.0.0.2, 10.0.0.3' }),
      ),
    ).toBeUndefined();
    expect(
      resolveClientIp(h({ 'x-forwarded-for': '::ffff:10.0.0.9, 10.0.0.1, 10.0.0.2, 10.0.0.3' })),
    ).toBeUndefined();
  });

  it('says which header the address came from', () => {
    expect(resolveClientAddress(h({ 'cloudfront-viewer-address': '203.0.113.7:1' }))).toEqual({
      ip: '203.0.113.7',
      source: 'viewer',
    });
  });

  it('a viewer header carrying two values (a forged one and a real one) is not trusted', () => {
    expect(
      resolveClientAddress(h({ 'cloudfront-viewer-address': '198.51.100.1:1, 203.0.113.7:2' })),
    ).toBeUndefined();
  });

  it('counts X-Forwarded-For entries for the log line', () => {
    expect(forwardedHopCount(h({}))).toBe(0);
    expect(forwardedHopCount(h({ 'x-forwarded-for': 'a, b, c, d' }))).toBe(4);
  });
});
