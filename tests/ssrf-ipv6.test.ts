import { describe, it, expect } from 'vitest';
import { assertPublicHttpUrl, ipv6Groups, isBlockedIp } from '../lib/scanner/ssrf';

describe('ipv6Groups', () => {
  it('expands compressed, mapped and dotted forms', () => {
    expect(ipv6Groups('::1')).toEqual([0, 0, 0, 0, 0, 0, 0, 1]);
    expect(ipv6Groups('::ffff:7f00:1')).toEqual([0, 0, 0, 0, 0, 0xffff, 0x7f00, 1]);
    expect(ipv6Groups('::ffff:127.0.0.1')).toEqual([0, 0, 0, 0, 0, 0xffff, 0x7f00, 1]);
    expect(ipv6Groups('2001:db8::8:800:200c:417a')).toEqual([
      0x2001, 0xdb8, 0, 0, 8, 0x800, 0x200c, 0x417a,
    ]);
    expect(ipv6Groups('fe80::1%eth0')).toEqual([0xfe80, 0, 0, 0, 0, 0, 0, 1]);
  });
  it('rejects non-IPv6', () => {
    expect(ipv6Groups('1.2.3.4')).toBeNull();
    expect(ipv6Groups('nope')).toBeNull();
  });
});

describe('IPv6 blocklist (prefix matching)', () => {
  it.each([
    ['::', 'unspecified'],
    ['::1', 'loopback'],
    ['::7f00:1', 'IPv4-compatible ::a.b.c.d (hex form of 127.0.0.1)'],
    ['::127.0.0.1', 'IPv4-compatible dotted'],
    ['::a00:1', 'IPv4-compatible 10.0.0.1'],
    ['::808:808', 'IPv4-compatible with a public IPv4 is still refused (deprecated form)'],
    ['::ffff:7f00:1', 'IPv4-mapped loopback, hex form'],
    ['::ffff:127.0.0.1', 'IPv4-mapped loopback, dotted'],
    ['::ffff:a9fe:a9fe', 'IPv4-mapped 169.254.169.254, hex form'],
    ['::ffff:a00:1', 'IPv4-mapped 10.0.0.1'],
    ['64:ff9b::7f00:1', 'NAT64 to 127.0.0.1'],
    ['64:ff9b::808:808', 'NAT64 to any address'],
    ['64:ff9b::a9fe:a9fe', 'NAT64 to the metadata address'],
    ['fe80::1', 'link-local'],
    ['fe9f:ffff::1', 'link-local fe80::/10 upper part'],
    ['febf::1', 'link-local last group of fe80::/10'],
    ['fec0::1', 'site-local fec0::/10'],
    ['feff::1', 'site-local fec0::/10 upper part'],
    ['fc00::1', 'unique local'],
    ['fdff::1', 'unique local upper'],
    ['ff02::1', 'multicast'],
  ])('blocks %s (%s)', (ip) => {
    expect(isBlockedIp(ip)).toBe(true);
  });

  it.each([
    ['2606:4700:4700::1111', 'Cloudflare DNS'],
    ['2001:4860:4860::8888', 'Google DNS'],
    ['2a00:1450:4001:81b::200e', 'a public address'],
    ['::ffff:808:808', 'IPv4-mapped public 8.8.8.8'],
    ['64:ff9a::1', 'just outside 64:ff9b::/96'],
    ['64:ff9b:1::1', 'inside 64:ff9b::/32 but outside the /96'],
    ['fe00::1', 'below fe80::/10'],
    ['fd::1', 'first group 0x00fd is not unique-local'],
    ['2001:db8::1', 'documentation prefix is not special-cased'],
  ])('allows %s (%s)', (ip) => {
    expect(isBlockedIp(ip)).toBe(false);
  });

  it('IPv6 literals in URLs are refused at the URL guard regardless of form', () => {
    for (const u of [
      'http://[::ffff:7f00:1]/',
      'http://[64:ff9b::7f00:1]/',
      'http://[fe80::1]/',
      'http://[::7f00:1]/',
    ]) {
      expect(() => assertPublicHttpUrl(u)).toThrow();
    }
  });
});
