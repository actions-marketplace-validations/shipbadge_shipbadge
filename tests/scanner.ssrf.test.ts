import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  DnsNotFoundError,
  isBlockedIp,
  assertPublicHttpUrl,
  resolveAndAssertPublic,
  SsrfBlockedError,
  validateScanTarget,
} from '../lib/scanner/ssrf';
import dns from 'node:dns/promises';

describe('scanner SSRF guards', () => {
  it('blocks private IPv4 ranges', () => {
    expect(isBlockedIp('10.0.0.1')).toBe(true);
    expect(isBlockedIp('127.0.0.1')).toBe(true);
    expect(isBlockedIp('169.254.169.254')).toBe(true);
    expect(isBlockedIp('192.168.1.1')).toBe(true);
    expect(isBlockedIp('8.8.8.8')).toBe(false);
  });

  it('rejects non-http(s) URLs', () => {
    expect(() => assertPublicHttpUrl('ftp://example.com')).toThrow(SsrfBlockedError);
  });

  it('rejects localhost hostnames', () => {
    expect(() => assertPublicHttpUrl('http://localhost/')).toThrow(SsrfBlockedError);
  });

  it('rejects literal private IPs in URL', () => {
    expect(() => assertPublicHttpUrl('http://127.0.0.1/')).toThrow(SsrfBlockedError);
  });

  describe('DNS resolution guard', () => {
    beforeEach(() => {
      vi.spyOn(dns, 'lookup').mockImplementation((async (
        hostname: string,
        options?: { all?: boolean },
      ) => {
        const records =
          hostname === 'evil.example'
            ? [{ address: '127.0.0.1', family: 4 as const }]
            : [{ address: '93.184.216.34', family: 4 as const }];
        if (options?.all) return records;
        return records[0];
      }) as unknown as typeof dns.lookup);
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('blocks hostname that resolves to loopback', async () => {
      await expect(resolveAndAssertPublic('evil.example')).rejects.toThrow(SsrfBlockedError);
    });

    it('allows hostname that resolves to public IP', async () => {
      await expect(resolveAndAssertPublic('example.com')).resolves.toBeUndefined();
    });

    it('validateScanTarget runs URL + DNS checks', async () => {
      await expect(validateScanTarget('https://evil.example')).rejects.toThrow(SsrfBlockedError);
    });

    it('a blocked resolution stays SSRF (not DNS_NOT_FOUND)', async () => {
      await expect(validateScanTarget('https://evil.example')).rejects.not.toBeInstanceOf(
        DnsNotFoundError,
      );
    });
  });

  describe('domains that do not resolve', () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('NXDOMAIN is DnsNotFoundError with a friendly message, not a security block', async () => {
      vi.spyOn(dns, 'lookup').mockRejectedValue(
        Object.assign(new Error('getaddrinfo ENOTFOUND x.invalid'), { code: 'ENOTFOUND' }),
      );
      const error = await validateScanTarget(
        'https://this-domain-definitely-does-not-exist.invalid',
      ).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(DnsNotFoundError);
      expect((error as Error).message).toBe(
        "We couldn't find that domain. Check the spelling and try again.",
      );
      // Still a hard stop for every caller that only knows SsrfBlockedError (redirects, robots, TLS probe).
      expect(error).toBeInstanceOf(SsrfBlockedError);
    });

    it('a lookup with no addresses is DnsNotFoundError too', async () => {
      vi.spyOn(dns, 'lookup').mockResolvedValue([] as never);
      await expect(validateScanTarget('https://empty.example')).rejects.toBeInstanceOf(
        DnsNotFoundError,
      );
    });

    it('localhost, private, metadata and IPv6 literals stay SSRF_BLOCKED without any lookup', async () => {
      const lookup = vi.spyOn(dns, 'lookup');
      for (const url of [
        'http://localhost/',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.1.2.3/',
        'http://[::1]/',
        'http://[::ffff:7f00:1]/',
      ]) {
        const error = await validateScanTarget(url).catch((e: unknown) => e);
        expect(error, url).toBeInstanceOf(SsrfBlockedError);
        expect(error, url).not.toBeInstanceOf(DnsNotFoundError);
      }
      expect(lookup).not.toHaveBeenCalled();
    });
  });
});
