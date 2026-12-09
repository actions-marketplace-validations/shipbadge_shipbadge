/**
 * Scan engine timing and redirect handling, with injected fakes (no network):
 * - robots.txt, the TLS handshake and the page fetch run concurrently; robots.txt has a short limit
 * - a hung page connect is hedged with a second attempt; resets are retried; at most 3 attempts
 * - an overall deadline turns a dead host into a clean, bounded TARGET_TIMEOUT
 * - a certificate the TLS handshake rejects yields a report, even if the page fetch hangs or resets
 * - a reset TLS handshake (read ECONNRESET) is retried
 * - http:// targets: redirect to https is scanned as https (info finding); plain http gets the high finding
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { SafeFetchOptions, SafeFetchResult } from '../lib/scanner/fetcher';
import type { TlsProbeResult, ScanEngineOptions } from '../lib/scanner/types';

const h = vi.hoisted(() => ({
  page: vi.fn(),
  robots: vi.fn(),
  calls: [] as Array<{ url: string; at: number; signal?: AbortSignal }>,
}));

vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: async (raw: string) => new URL(raw) };
});
vi.mock('../lib/scanner/fetcher', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/fetcher')>();
  return {
    ...actual,
    isAllowedByRobots: (...a: unknown[]) => h.robots(...a),
    safeFetch: (url: string, opts: SafeFetchOptions) => {
      h.calls.push({ url, at: Date.now(), signal: opts.signal });
      // Path probes and assets: quick 404s. The page the user asked for: whatever the test says.
      if (/\/(\.env|\.git\/HEAD|health)$/.test(new URL(url).pathname))
        return Promise.resolve(res(url, 'Not found', 404));
      return h.page(url, opts);
    },
  };
});

import { runExposureScan, SsrfBlockedError } from '../lib/scanner/engine';

const DAY = 86_400_000;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function res(
  url: string,
  body = '<html><body>hi</body></html>',
  status = 200,
  headers: Record<string, string> = {},
): SafeFetchResult {
  return {
    url,
    status,
    headers: new Headers({ 'content-type': 'text/html', ...headers }),
    bodyText: body,
    contentType: 'text/html',
  };
}
/** A page fetch that never answers (hung TCP connect) until its signal aborts or its time limit ends. */
function hang(opts: SafeFetchOptions): Promise<SafeFetchResult> {
  return new Promise((_resolve, reject) => {
    const t = setTimeout(
      () => reject(Object.assign(new Error('Request timed out'), { name: 'TimeoutError' })),
      opts.timeoutMs,
    );
    opts.signal?.addEventListener('abort', () => {
      clearTimeout(t);
      reject(opts.signal!.reason);
    });
  });
}
function fetchError(code: string): Error {
  return Object.assign(new TypeError('fetch failed'), {
    cause: Object.assign(new Error(code), { code }),
  });
}
function probe(
  over: Partial<TlsProbeResult> = {},
  cert: Partial<NonNullable<TlsProbeResult['cert']>> = {},
): TlsProbeResult {
  return {
    host: 'x.test',
    port: 443,
    protocol: 'TLSv1.3',
    pqOffered: true,
    negotiatedGroupId: 0x11ec,
    authorized: true,
    cert: {
      subject: 'x.test',
      issuer: 'Test CA',
      keyType: 'EC',
      curve: 'P-384',
      keyBits: 384,
      notBefore: new Date(Date.now() - 10 * DAY),
      notAfter: new Date(Date.now() + 80 * DAY),
      ...cert,
    },
    ...over,
  };
}
const pageCalls = (path = '/') => h.calls.filter((c) => new URL(c.url).pathname === path);
const scan = (url: string, opts: Partial<ScanEngineOptions> = {}) =>
  runExposureScan(url, { mode: 'quick', tlsProbe: async () => probe(), ...opts });

beforeEach(() => {
  h.calls.length = 0;
  h.page.mockReset().mockImplementation(async (url: string, opts: SafeFetchOptions) => {
    opts.onResponse?.(true);
    return res(url);
  });
  h.robots.mockReset().mockResolvedValue(true);
});

describe('concurrency and robots.txt', () => {
  it('decides robots.txt FIRST: the page GET and the TLS handshake only start after it allows the scan', async () => {
    const started: Record<string, number> = {};
    const t0 = Date.now();
    h.robots.mockImplementation(async () => {
      started.robots = Date.now() - t0;
      await sleep(150);
      started.robotsDone = Date.now() - t0;
      return true;
    });
    h.page.mockImplementation(async (url: string) => {
      started.page = Date.now() - t0;
      return res(url);
    });
    const report = await scan('https://x.test/', {
      tlsProbe: async () => {
        started.tls = Date.now() - t0;
        return probe();
      },
    });
    expect(started.robots).toBeLessThan(50);
    expect(started.page).toBeGreaterThanOrEqual(started.robotsDone - 5);
    expect(started.tls).toBeGreaterThanOrEqual(started.robotsDone - 5);
    expect(report.tls?.version).toBe('TLSv1.3');
  });

  it('a slow robots.txt that times out fails open and the scan proceeds', async () => {
    h.robots.mockImplementation(async () => {
      await sleep(40);
      return true; // isAllowedByRobots resolves true on timeout / unreachable
    });
    const report = await scan('https://x.test/', { robotsTimeoutMs: 20 });
    expect(report.meta.pagesFetched).toBeGreaterThanOrEqual(1);
  });

  it('gives robots.txt a short time limit (<= 3 s) and fails open', async () => {
    await scan('https://x.test/');
    const timeoutMs = h.robots.mock.calls[0][2] as number;
    expect(timeoutMs).toBeGreaterThan(0);
    expect(timeoutMs).toBeLessThanOrEqual(3000);
  });

  it('robots.txt disallow blocks the scan before the page, the TLS handshake or any probe starts', async () => {
    h.robots.mockImplementation(async () => {
      await sleep(30);
      return false;
    });
    const tlsProbe = vi.fn(async () => probe());
    await expect(scan('https://x.test/', { tlsProbe })).rejects.toBeInstanceOf(SsrfBlockedError);
    expect(pageCalls()).toHaveLength(0);
    expect(tlsProbe).not.toHaveBeenCalled();
  });
});

describe('page fetch: hedging, retries and the overall deadline', () => {
  it('a hung connect is hedged: a second attempt starts, wins, and the first is cancelled', async () => {
    let n = 0;
    h.page.mockImplementation(async (url: string, opts: SafeFetchOptions) => {
      if (n++ === 0) return hang(opts);
      opts.onResponse?.(true);
      return res(url);
    });
    const t0 = Date.now();
    const report = await scan('https://x.test/', { pageHedgeMs: 100 });
    expect(Date.now() - t0).toBeLessThan(1500);
    expect(report.meta.pagesFetched).toBeGreaterThanOrEqual(1);
    const calls = pageCalls();
    expect(calls).toHaveLength(2);
    expect(calls[1].at - calls[0].at).toBeGreaterThanOrEqual(100);
    expect(calls[0].signal?.aborted).toBe(true);
  });

  it('does not hedge while a response body is downloading (headers already arrived)', async () => {
    h.page.mockImplementation(async (url: string, opts: SafeFetchOptions) => {
      opts.onResponse?.(true);
      await sleep(400);
      return res(url);
    });
    await scan('https://x.test/', { pageHedgeMs: 50 });
    expect(pageCalls()).toHaveLength(1);
  });

  it('a reset connection is retried on a fresh one', async () => {
    let n = 0;
    h.page.mockImplementation(async (url: string, opts: SafeFetchOptions) => {
      if (n++ === 0) throw fetchError('ECONNRESET');
      opts.onResponse?.(true);
      return res(url);
    });
    const report = await scan('https://x.test/');
    expect(report.summary.score).toBeGreaterThan(0);
    expect(pageCalls()).toHaveLength(2);
  });

  it('a host that never answers gets a clean 504 TARGET_TIMEOUT within the page limit, after at most 3 attempts', async () => {
    h.page.mockImplementation((_url: string, opts: SafeFetchOptions) => hang(opts));
    const t0 = Date.now();
    await expect(
      scan('https://x.test/', { fetchTimeoutMs: 2000, pageHedgeMs: 100 }),
    ).rejects.toMatchObject({
      name: 'ScanFetchError',
      statusCode: 504,
      code: 'TARGET_TIMEOUT',
    });
    expect(Date.now() - t0).toBeLessThan(3000);
    expect(pageCalls()).toHaveLength(3);
  });

  it('the overall scan deadline caps the page fetch even when the per-request limit is longer', async () => {
    h.page.mockImplementation((_url: string, opts: SafeFetchOptions) => hang(opts));
    const t0 = Date.now();
    await expect(
      scan('https://x.test/', { deadlineMs: 1200, fetchTimeoutMs: 12_000 }),
    ).rejects.toMatchObject({ code: 'TARGET_TIMEOUT' });
    expect(Date.now() - t0).toBeLessThan(2000);
  });

  it('a certificate failure is final: no second attempt, partial report', async () => {
    h.page.mockRejectedValue(fetchError('CERT_HAS_EXPIRED'));
    const report = await scan('https://x.test/', {
      pageHedgeMs: 50,
      tlsProbe: async () =>
        probe(
          { authorized: false, authorizationError: 'CERT_HAS_EXPIRED' },
          { notAfter: new Date(Date.now() - 5 * DAY) },
        ),
    });
    expect(report.meta.partial?.reason).toBe('cert_expired');
    expect(pageCalls()).toHaveLength(1);
  });

  it('skips further checks once the budget is spent and says so', async () => {
    h.page.mockImplementation(async (url: string, opts: SafeFetchOptions) => {
      opts.onResponse?.(true);
      await sleep(700);
      return res(url, '<html><script src="/app.js"></script></html>');
    });
    const report = await scan('https://x.test/', { deadlineMs: 1500 });
    expect(report.disclaimers.join(' ')).toMatch(/responded slowly/);
    expect(pageCalls('/.env')).toHaveLength(0);
  });
});

describe('certificate errors produce a report instead of a timeout', () => {
  it('a certificate the handshake rejected decides the report without waiting for a hung page fetch', async () => {
    h.page.mockImplementation((_url: string, opts: SafeFetchOptions) => hang(opts));
    const t0 = Date.now();
    const report = await scan('https://wrong.host.test/', {
      tlsProbe: async () => {
        await sleep(20);
        return probe({ authorized: false, authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID' });
      },
    });
    expect(Date.now() - t0).toBeLessThan(1000);
    expect(report.meta.partial?.reason).toBe('cert_hostname_mismatch');
    expect(report.findings.some((f) => f.severity === 'high' && /hostname/i.test(f.title))).toBe(
      true,
    );
    expect(report.summary.score).toBeLessThanOrEqual(45);
    expect(pageCalls()[0].signal?.aborted).toBe(true);
  });

  it('page fetch reset every time, handshake shows a self-signed cert: report (not 502)', async () => {
    h.page.mockRejectedValue(fetchError('ECONNRESET'));
    const report = await scan('https://self-signed.test/', {
      tlsProbe: async () => {
        await sleep(900); // finishes after the page fetch has given up
        return probe({ authorized: false, authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT' });
      },
    });
    expect(report.meta.partial?.reason).toBe('cert_self_signed');
    expect(report.summary.score).toBeLessThanOrEqual(40);
    expect(pageCalls()).toHaveLength(3);
  });

  it('page fetch fails without a certificate problem and the handshake is fine: clean 502', async () => {
    h.page.mockRejectedValue(fetchError('ECONNREFUSED'));
    await expect(scan('https://down.test/')).rejects.toMatchObject({
      statusCode: 502,
      code: 'TARGET_UNREACHABLE',
    });
  });
});

describe('TLS handshake retries', () => {
  it('retries a reset handshake (read ECONNRESET) and reports the real TLS result', async () => {
    let n = 0;
    const tlsProbe = vi.fn(async () => {
      if (n++ === 0) throw Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' });
      return probe();
    });
    const report = await scan('https://x.test/', { tlsProbe });
    expect(tlsProbe).toHaveBeenCalledTimes(2);
    expect(report.tls?.version).toBe('TLSv1.3');
    expect(report.findings.some((f) => f.title === 'TLS check could not complete')).toBe(false);
  });

  it('retries a timed-out handshake only once, then reports it as info', async () => {
    const tlsProbe = vi.fn(async () => {
      throw new Error('TLS handshake timed out after 6000ms');
    });
    const report = await scan('https://x.test/', { tlsProbe });
    expect(tlsProbe).toHaveBeenCalledTimes(2);
    expect(report.findings.find((f) => f.title === 'TLS check could not complete')?.severity).toBe(
      'info',
    );
  });

  it('never retries a blocked target', async () => {
    const tlsProbe = vi.fn(async () => {
      throw new SsrfBlockedError('Target resolves to a blocked address');
    });
    await scan('https://x.test/', { tlsProbe });
    expect(tlsProbe).toHaveBeenCalledTimes(1);
  });
});

describe('http:// targets', () => {
  it('http that redirects to https: the https page is scanned and scored, with an info finding', async () => {
    h.page.mockImplementation(async (_url: string, opts: SafeFetchOptions) => {
      opts.onResponse?.(false);
      opts.onResponse?.(true);
      return res('https://github.test/', '<html></html>', 200, {
        'strict-transport-security': 'max-age=31536000',
      });
    });
    const tlsProbe = vi.fn(async (target: URL) => probe({ host: target.hostname }));
    const report = await scan('http://github.test', { tlsProbe });

    expect(report.meta.targetUrl).toBe('http://github.test/');
    expect(report.meta.scannedUrl).toBe('https://github.test/');
    expect(report.findings.some((f) => f.title === 'Site not served over HTTPS')).toBe(false);
    const redirect = report.findings.find((f) => f.ruleId === 'tls.http_redirects_to_https');
    expect(redirect).toMatchObject({ severity: 'info', title: 'HTTP redirects to HTTPS' });
    expect(redirect?.evidence).toContain('https://github.test/');
    // TLS is checked on the host that actually serves https, and only after the redirect is known.
    expect(tlsProbe).toHaveBeenCalledTimes(1);
    expect((tlsProbe.mock.calls[0] as unknown as [URL])[0].protocol).toBe('https:');
    expect(report.tls?.version).toBe('TLSv1.3');
    // Path probes follow the upgrade on the same host.
    expect(h.calls.some((c) => c.url === 'https://github.test/.env')).toBe(true);
  });

  it('http that stays on http: high "Site not served over HTTPS", no TLS block, no TLS probe', async () => {
    const tlsProbe = vi.fn(async () => probe());
    const report = await scan('http://neverssl.test', { tlsProbe });
    expect(report.meta.scannedUrl).toBe('http://neverssl.test/');
    expect(report.findings.find((f) => f.title === 'Site not served over HTTPS')?.severity).toBe(
      'high',
    );
    expect(report.findings.some((f) => f.ruleId === 'tls.http_redirects_to_https')).toBe(false);
    expect(report.tls).toBeUndefined();
    expect(tlsProbe).not.toHaveBeenCalled();
  });

  it('a redirect to https on another host: TLS checks that host, path probes stay on the requested origin', async () => {
    h.page.mockImplementation(async () => res('https://www.other.test/'));
    const tlsProbe = vi.fn(async () => probe());
    const report = await scan('http://site.test', { tlsProbe });
    expect(report.meta.scannedUrl).toBe('https://www.other.test/');
    expect((tlsProbe.mock.calls[0] as unknown as [URL])[0].hostname).toBe('www.other.test');
    expect(h.calls.some((c) => c.url === 'http://site.test/.env')).toBe(true);
    expect(h.calls.some((c) => c.url.startsWith('https://www.other.test/.env'))).toBe(false);
  });

  it('https targets report scannedUrl too (same as the target without a redirect)', async () => {
    const report = await scan('https://x.test/a');
    expect(report.meta.scannedUrl).toBe('https://x.test/a');
  });
});
