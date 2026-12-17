import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  INVALID_URL_MESSAGE,
  SCAN_ENDPOINT,
  SCAN_ERROR_MESSAGES,
  SCAN_HANDOFF_KEY,
  createShareLink,
  formatCachedAgo,
  mapHttpErrorToUi,
  normalizeScanUrl,
  runFreeQuickScan,
  stashScanHandoff,
  takeScanHandoff,
} from '@/lib/ui/scanService';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

/** The managed firewall's answer: an HTML page, not JSON. */
const firewallPage = () =>
  new Response(
    '<html><body><h1>403 ERROR</h1><p>The request could not be satisfied.</p></body></html>',
    {
      status: 403,
      headers: { 'Content-Type': 'text/html' },
    },
  );

describe('normalizeScanUrl', () => {
  it('adds https when missing (bare domains and IPs)', () => {
    expect(normalizeScanUrl('example.com')).toBe('https://example.com/');
    expect(normalizeScanUrl('8.8.8.8')).toBe('https://8.8.8.8/');
    expect(normalizeScanUrl('my-app.vercel.app/path?q=1')).toBe(
      'https://my-app.vercel.app/path?q=1',
    );
  });

  it('keeps an explicit http(s) scheme, trims whitespace and lowercases scheme and host', () => {
    expect(normalizeScanUrl('  http://example.com/app  ')).toBe('http://example.com/app');
    expect(normalizeScanUrl('HTTPS://Example.com')).toBe('https://example.com/');
    expect(normalizeScanUrl('HTTPS://GITHUB.COM')).toBe('https://github.com/');
    expect(normalizeScanUrl('Http://Example.com')).toBe('http://example.com/');
    expect(normalizeScanUrl('https://[2606:4700:4700::1111]/')).toBe(
      'https://[2606:4700:4700::1111]/',
    );
  });

  it('rejects input that is not a website address', () => {
    for (const input of [
      '',
      '   ',
      'not a url',
      'not a url!!!',
      'localhost',
      'https://intranet',
      'http://',
      'example.',
    ]) {
      expect(normalizeScanUrl(input)).toBeNull();
    }
  });

  it('rejects non-http schemes', () => {
    expect(normalizeScanUrl('ftp://example.com')).toBeNull();
    expect(normalizeScanUrl('javascript:alert(1)')).toBeNull();
    expect(normalizeScanUrl('file:///etc/passwd')).toBeNull();
  });
});

describe('mapHttpErrorToUi', () => {
  it('maps the daily limit to "try again tomorrow" and keeps the time until reset', () => {
    const err = mapHttpErrorToUi(
      429,
      { success: false, error: 'x', code: 'RATE_LIMITED' },
      '16023',
    );
    expect(err.kind).toBe('rate_limit');
    expect(err.message).toBe('Free scan limit reached. Try again tomorrow.');
    expect(err.retryAfterSeconds).toBe(16023);
  });

  it('maps the short burst limit to different wording than the daily limit', () => {
    const burst = mapHttpErrorToUi(429, { error: 'x', code: 'RATE_LIMITED_BURST' }, '10');
    const daily = mapHttpErrorToUi(429, { error: 'x', code: 'RATE_LIMITED' }, '3600');
    expect(burst.kind).toBe('rate_limit_burst');
    expect(burst.message).toMatch(/wait a few seconds/i);
    expect(burst.message).not.toBe(daily.message);
    expect(burst.retryAfterSeconds).toBe(10);
  });

  it('treats a bare 429 as the daily limit', () => {
    expect(mapHttpErrorToUi(429, {}, null).kind).toBe('rate_limit');
  });

  it('maps SCANNER_BUSY (503 with Retry-After)', () => {
    const err = mapHttpErrorToUi(503, { error: 'busy', code: 'SCANNER_BUSY' }, '5');
    expect(err).toEqual({
      kind: 'busy',
      message: SCAN_ERROR_MESSAGES.busy,
      retryAfterSeconds: 5,
      busyReason: 'busy',
    });
  });

  it("tells the service's daily capacity from many scans at once (the server's reason)", () => {
    const err = mapHttpErrorToUi(
      503,
      { error: 'busy', code: 'SCANNER_BUSY', reason: 'daily_capacity' },
      '600',
    );
    expect(err).toEqual({
      kind: 'busy',
      message: SCAN_ERROR_MESSAGES.busyDaily,
      retryAfterSeconds: 600,
      busyReason: 'daily_capacity',
    });
  });

  it('maps PAYLOAD_TOO_LARGE and a bare 413', () => {
    expect(mapHttpErrorToUi(413, { error: 'x', code: 'PAYLOAD_TOO_LARGE' }, null).kind).toBe(
      'too_large',
    );
    expect(mapHttpErrorToUi(413, {}, null).kind).toBe('too_large');
  });

  it("maps SSRF_BLOCKED to can't be scanned", () => {
    const err = mapHttpErrorToUi(
      400,
      { error: 'Target resolves to a private address', code: 'SSRF_BLOCKED' },
      null,
    );
    expect(err).toEqual({ kind: 'ssrf_blocked', message: "This address can't be scanned." });
  });

  it('maps DNS_NOT_FOUND to the domain-not-found copy', () => {
    const err = mapHttpErrorToUi(400, { error: 'x', code: 'DNS_NOT_FOUND' }, null);
    expect(err.kind).toBe('dns_not_found');
    expect(err.message).toBe(SCAN_ERROR_MESSAGES.dnsNotFound);
  });

  it('maps INVALID_URL and a plain 400 to the friendly address hint', () => {
    for (const body of [
      { error: 'raw sentence', code: 'INVALID_URL' },
      { error: 'raw sentence' },
    ]) {
      const err = mapHttpErrorToUi(400, body, null);
      expect(err).toEqual({ kind: 'invalid_url', message: INVALID_URL_MESSAGE });
    }
  });

  it('maps TARGET_TIMEOUT (and a bare 504) to a retry message', () => {
    for (const body of [{ error: 'x', code: 'TARGET_TIMEOUT' }, {}]) {
      const err = mapHttpErrorToUi(504, body, null);
      expect(err).toEqual({ kind: 'timeout', message: SCAN_ERROR_MESSAGES.timeout });
    }
  });

  it('maps TARGET_DENYLISTED (403 JSON) to an opt-out message, not the firewall message', () => {
    const err = mapHttpErrorToUi(403, { error: 'x', code: 'TARGET_DENYLISTED' }, null);
    expect(err.kind).toBe('denylisted');
    expect(err.message).toMatch(/asked not to be scanned/);
  });

  it('maps a non-JSON HTML 403 from the managed firewall to "This address can\'t be scanned."', () => {
    const err = mapHttpErrorToUi(403, {}, null, false);
    expect(err).toEqual({ kind: 'ssrf_blocked', message: "This address can't be scanned." });
  });

  it('matches codes case-insensitively', () => {
    expect(mapHttpErrorToUi(400, { error: 'x', code: 'ssrf_blocked' }, null).kind).toBe(
      'ssrf_blocked',
    );
  });

  it('keeps the server message for a 400 code it does not know', () => {
    const err = mapHttpErrorToUi(400, { error: 'Something specific', code: 'BRAND_NEW' }, null);
    expect(err).toEqual({ kind: 'invalid_url', message: 'Something specific' });
  });

  it('maps unavailable statuses and anything else', () => {
    for (const status of [404, 501, 502, 503]) {
      expect(mapHttpErrorToUi(status, {}, null).kind).toBe('backend_unavailable');
    }
    expect(mapHttpErrorToUi(500, { error: 'Boom', code: 'SCAN_FAILED' }, null)).toEqual({
      kind: 'unknown',
      message: 'Boom',
    });
    expect(mapHttpErrorToUi(500, {}, null).message).toBe('Request failed (500)');
  });

  it('parses an HTTP-date Retry-After and tolerates garbage', () => {
    const inTwoMinutes = new Date(Date.now() + 120_000).toUTCString();
    const secs = mapHttpErrorToUi(429, {}, inTwoMinutes).retryAfterSeconds ?? 0;
    expect(secs).toBeGreaterThan(100);
    expect(secs).toBeLessThanOrEqual(120);
    expect(mapHttpErrorToUi(429, {}, 'soon').retryAfterSeconds).toBeUndefined();
    expect(mapHttpErrorToUi(429, {}, null).retryAfterSeconds).toBeUndefined();
  });
});

describe('runFreeQuickScan', () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('posts the normalised URL to the relative /api/scan endpoint', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, { success: true, report: buildMockScanReport('https://example.com/') }),
    );

    await runFreeQuickScan('  HTTPS://Example.com ');

    expect(SCAN_ENDPOINT).toBe('/api/scan');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/scan');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body)).toEqual({ url: 'https://example.com/' });
  });

  it('does not call the API for input that is not a website address', async () => {
    const result = await runFreeQuickScan('not a url');
    expect(result).toEqual({
      ok: false,
      error: { kind: 'invalid_url', message: INVALID_URL_MESSAGE },
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('returns the live report on success, not flagged as cached', async () => {
    const report = buildMockScanReport('https://example.com/');
    fetchMock.mockResolvedValue(jsonResponse(200, { success: true, report }));

    const result = await runFreeQuickScan('example.com');

    expect(result).toEqual({ ok: true, report, cached: false, cachedAt: undefined });
  });

  it('surfaces cached:true and cachedAt from the API', async () => {
    const report = buildMockScanReport('https://example.com/');
    fetchMock.mockResolvedValue(
      jsonResponse(200, {
        success: true,
        report,
        cached: true,
        cachedAt: '2026-12-09T10:00:00.000Z',
      }),
    );

    const result = await runFreeQuickScan('example.com');

    expect(result).toEqual({
      ok: true,
      report,
      cached: true,
      cachedAt: '2026-12-09T10:00:00.000Z',
    });
  });

  it('maps the daily limit with Retry-After', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(
        429,
        { success: false, error: 'x', code: 'RATE_LIMITED' },
        { 'Retry-After': '3600' },
      ),
    );
    const result = await runFreeQuickScan('example.com');
    expect(result).toMatchObject({
      ok: false,
      error: { kind: 'rate_limit', retryAfterSeconds: 3600 },
    });
  });

  it('maps the burst limit', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(
        429,
        { success: false, error: 'x', code: 'RATE_LIMITED_BURST' },
        { 'Retry-After': '10' },
      ),
    );
    const result = await runFreeQuickScan('example.com');
    expect(result).toMatchObject({
      ok: false,
      error: { kind: 'rate_limit_burst', retryAfterSeconds: 10 },
    });
  });

  it('maps SCANNER_BUSY', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(
        503,
        { success: false, error: 'x', code: 'SCANNER_BUSY' },
        { 'Retry-After': '5' },
      ),
    );
    const result = await runFreeQuickScan('example.com');
    expect(result).toMatchObject({ ok: false, error: { kind: 'busy', retryAfterSeconds: 5 } });
  });

  it('handles the firewall\'s non-JSON HTML 403 as "This address can\'t be scanned."', async () => {
    fetchMock.mockResolvedValue(firewallPage());
    const result = await runFreeQuickScan('http://169.254.169.254/latest/meta-data');
    expect(result).toEqual({
      ok: false,
      error: { kind: 'ssrf_blocked', message: "This address can't be scanned." },
    });
  });

  it('maps every scanner error code to a friendly message', async () => {
    const cases: Array<[number, string, string]> = [
      [400, 'SSRF_BLOCKED', 'ssrf_blocked'],
      [400, 'DNS_NOT_FOUND', 'dns_not_found'],
      [400, 'INVALID_URL', 'invalid_url'],
      [403, 'TARGET_DENYLISTED', 'denylisted'],
      [413, 'PAYLOAD_TOO_LARGE', 'too_large'],
      [504, 'TARGET_TIMEOUT', 'timeout'],
    ];
    for (const [status, code, kind] of cases) {
      fetchMock.mockResolvedValue(
        jsonResponse(status, { success: false, error: 'raw server text', code }),
      );
      const result = await runFreeQuickScan('example.com');
      expect(result).toMatchObject({ ok: false, error: { kind } });
      expect(JSON.stringify(result)).not.toMatch(/raw server text/);
    }
  });

  it('returns a network error when fetch rejects', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    const result = await runFreeQuickScan('example.com');
    expect(result).toEqual({
      ok: false,
      error: { kind: 'network', message: SCAN_ERROR_MESSAGES.network },
    });
  });

  it.each([null, false, 1, 'text', [], { success: true }, { success: true, report: 1 }])(
    'returns controlled scan and share errors for a malformed JSON envelope: %j',
    async (body) => {
      fetchMock
        .mockResolvedValueOnce(jsonResponse(200, body))
        .mockResolvedValueOnce(jsonResponse(201, body));
      await expect(runFreeQuickScan('example.com')).resolves.toMatchObject({
        ok: false,
        error: { kind: 'unknown', message: expect.any(String) },
      });
      await expect(createShareLink('test')).resolves.toMatchObject({
        ok: false,
        message: expect.any(String),
      });
    },
  );

  it('still maps the HTTP status when the JSON envelope is null', async () => {
    fetchMock.mockResolvedValue(jsonResponse(429, null, { 'Retry-After': '10' }));
    await expect(runFreeQuickScan('example.com')).resolves.toMatchObject({
      ok: false,
      error: { kind: 'rate_limit', retryAfterSeconds: 10 },
    });
  });

  it('never reads import.meta.env or a base URL: the endpoint is same-origin', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, { success: true, report: buildMockScanReport('https://a.example/') }),
    );
    await runFreeQuickScan('a.example');
    expect(String(fetchMock.mock.calls[0][0]).startsWith('/')).toBe(true);
  });
});

describe('formatCachedAgo', () => {
  const now = Date.parse('2026-12-09T12:00:00.000Z');

  it('says how many minutes ago the report was made', () => {
    expect(formatCachedAgo('2026-12-09T11:53:00.000Z', now)).toBe('7 minutes ago');
    expect(formatCachedAgo('2026-12-09T11:59:00.000Z', now)).toBe('1 minute ago');
    expect(formatCachedAgo('2026-12-09T11:59:40.000Z', now)).toBe('less than a minute ago');
  });

  it('switches to hours from 60 minutes and days from 24 hours', () => {
    expect(formatCachedAgo('2026-12-09T11:01:00.000Z', now)).toBe('59 minutes ago');
    expect(formatCachedAgo('2026-12-09T11:00:00.000Z', now)).toBe('1 hour ago');
    expect(formatCachedAgo('2026-12-09T09:30:00.000Z', now)).toBe('2 hours ago');
    expect(formatCachedAgo('2026-12-08T12:01:00.000Z', now)).toBe('23 hours ago');
    expect(formatCachedAgo('2026-12-08T12:00:00.000Z', now)).toBe('1 day ago');
    expect(formatCachedAgo('2026-12-06T12:00:00.000Z', now)).toBe('3 days ago');
  });

  it('is null for a missing or unusable time, and never negative', () => {
    expect(formatCachedAgo(undefined, now)).toBeNull();
    expect(formatCachedAgo('not a date', now)).toBeNull();
    expect(formatCachedAgo('2026-12-09T12:05:00.000Z', now)).toBe('less than a minute ago');
  });
});

describe('scan handoff', () => {
  const store = new Map<string, string>();

  beforeEach(() => {
    store.clear();
    vi.stubGlobal('window', {
      sessionStorage: {
        getItem: (k: string) => store.get(k) ?? null,
        setItem: (k: string, v: string) => void store.set(k, v),
        removeItem: (k: string) => void store.delete(k),
      },
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('is read exactly once', () => {
    stashScanHandoff('https://example.com/');
    expect(store.has(SCAN_HANDOFF_KEY)).toBe(true);
    expect(takeScanHandoff()).toBe('https://example.com/');
    expect(store.has(SCAN_HANDOFF_KEY)).toBe(false);
    expect(takeScanHandoff()).toBeNull();
  });

  it('ignores a malformed or non-URL entry (and removes it)', () => {
    store.set(SCAN_HANDOFF_KEY, '{not json');
    expect(takeScanHandoff()).toBeNull();
    store.set(SCAN_HANDOFF_KEY, JSON.stringify({ scanUrl: 'ftp://x.example' }));
    expect(takeScanHandoff()).toBeNull();
    expect(store.size).toBe(0);
  });
});
