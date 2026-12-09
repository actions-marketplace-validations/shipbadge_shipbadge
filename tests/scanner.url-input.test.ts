/**
 * Scan URL input: bare hosts / IPs get https://, scheme and host are case-insensitive, junk and other
 * schemes are INVALID_URL with a friendly message. Domains that do not resolve are DNS_NOT_FOUND,
 * not SSRF_BLOCKED.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { callScan, resetQuota } from './helpers/scanRoute';

const m = vi.hoisted(() => ({ validate: vi.fn(), runScan: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

import { normalizeScanUrl, SCAN_URL_HINT, scanRequestBodySchema } from '../lib/scanner/scanUrl';
import { DnsNotFoundError, SsrfBlockedError } from '../lib/scanner/ssrf';

describe('normalizeScanUrl', () => {
  it.each([
    ['example.com', 'https://example.com/'],
    ['8.8.8.8', 'https://8.8.8.8/'],
    ['example.com/path', 'https://example.com/path'],
    ['example.com:8443', 'https://example.com:8443/'],
    ['example.com:8443/x?y=1', 'https://example.com:8443/x?y=1'],
    ['HTTPS://GITHUB.COM', 'https://github.com/'],
    ['Http://Example.com/Path', 'http://example.com/Path'],
    ['  https://example.com  ', 'https://example.com/'],
    ['\thttps://example.com\n', 'https://example.com/'],
    ['http://example.com', 'http://example.com/'],
    ['https://1.1.1.1', 'https://1.1.1.1/'],
    ['//example.com', 'https://example.com/'],
    ['bücher.de', 'https://xn--bcher-kva.de/'],
    ['my_site.example.com', 'https://my_site.example.com/'],
    // Format only: the SSRF guard decides about these later.
    ['localhost:3000', 'https://localhost:3000/'],
    ['[::1]', 'https://[::1]/'],
  ])('accepts %j -> %s', (input, expected) => {
    expect(normalizeScanUrl(input)).toBe(expected);
  });

  it.each([
    '',
    '   ',
    'not a url',
    'exa mple.com',
    'https://exa mple.com',
    'example.com/a b',
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    'javascript://alert(1)',
    'ftp://example.com',
    'FTP://EXAMPLE.COM',
    'data:text/html,<script>1</script>',
    'file:///etc/passwd',
    'mailto:a@b.c',
    'http://',
    'https://',
    'http:/example.com',
    'https:example.com',
    'example.com:abc',
    'example.com:99999',
    'user:pass@example.com',
    '.',
    '...',
    '-',
    '/path',
    `https://example.com/${'a'.repeat(2100)}`,
  ])('rejects %j', (input) => {
    expect(normalizeScanUrl(input)).toBeNull();
  });

  it.each([undefined, null, 42, {}, ['example.com']])('rejects non-string %j', (input) => {
    expect(normalizeScanUrl(input)).toBeNull();
  });

  it('schema: normalises valid input and reports the friendly hint otherwise', () => {
    expect(scanRequestBodySchema.parse({ url: 'GitHub.com' })).toEqual({
      url: 'https://github.com/',
    });
    const bad = scanRequestBodySchema.safeParse({ url: 'ftp://x' });
    expect(bad.success).toBe(false);
    expect(bad.error?.issues[0].message).toBe(SCAN_URL_HINT);
    expect(scanRequestBodySchema.safeParse({}).success).toBe(false);
  });
});

describe('POST /api/scan input handling', () => {
  const REPORT = { meta: { scanId: 's1' }, summary: { score: 90 }, findings: [], disclaimers: [] };
  const post = (url: unknown) => callScan({ url });

  beforeEach(() => {
    resetQuota();
    m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
    m.runScan.mockReset().mockResolvedValue(REPORT);
  });

  it.each([
    ['example.com', 'https://example.com/'],
    ['8.8.8.8', 'https://8.8.8.8/'],
    ['HTTPS://GITHUB.COM', 'https://github.com/'],
    ['example.com:8443/path', 'https://example.com:8443/path'],
    ['  http://neverssl.com  ', 'http://neverssl.com/'],
  ])('scans %j as %s', async (input, normalised) => {
    const res = await post(input);
    expect(res.status).toBe(200);
    expect(m.validate).toHaveBeenCalledWith(normalised);
    expect(m.runScan).toHaveBeenCalledWith(normalised, { mode: 'quick', deadlineMs: 18000 });
  });

  it.each([
    'not a url',
    '',
    'javascript:alert(1)',
    'ftp://example.com',
    'data:,x',
    'file:///etc/passwd',
    'exa mple.com',
    42,
  ])('rejects %j as INVALID_URL with the friendly hint', async (input) => {
    const res = await post(input);
    expect(res.status).toBe(400);
    expect(res.body).toEqual({
      success: false,
      error: 'Enter a website address like example.com or https://example.com',
      code: 'INVALID_URL',
    });
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('a domain that does not resolve is 400 DNS_NOT_FOUND with a friendly message', async () => {
    m.validate.mockRejectedValue(new DnsNotFoundError());
    const res = await post('https://this-domain-definitely-does-not-exist-ss-test-2026.invalid');
    expect(res.status).toBe(400);
    expect(res.body).toEqual({
      success: false,
      error: "We couldn't find that domain. Check the spelling and try again.",
      code: 'DNS_NOT_FOUND',
    });
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it.each(['http://localhost', 'http://169.254.169.254/latest/meta-data/'])(
    'real SSRF blocks stay SSRF_BLOCKED (%s)',
    async (url) => {
      m.validate.mockRejectedValue(new SsrfBlockedError('Target IP is not allowed'));
      const res = await post(url);
      expect(res.status).toBe(400);
      expect(res.body.code).toBe('SSRF_BLOCKED');
    },
  );

  it('a redirect to a domain that does not resolve (seen during the scan) is DNS_NOT_FOUND too', async () => {
    m.runScan.mockRejectedValue(new DnsNotFoundError());
    const res = await post('https://redirects-to-nowhere.test');
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('DNS_NOT_FOUND');
  });
});
