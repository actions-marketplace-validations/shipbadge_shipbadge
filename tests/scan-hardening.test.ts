/**
 * Launch hardening: free-quota accounting (refund only for pre-flight rejections), scanner identity,
 * robots.txt TTL, SCANNER_DENYLIST and the per-request abuse-trail log line.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { callScan, freshIp, resetQuota, uniqueSite } from './helpers/scanRoute';
import { DEFAULT_SCAN_DAILY_LIMIT as LIMIT } from '../lib/limits';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));

vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

import { DnsNotFoundError, SsrfBlockedError, TargetDenylistedError } from '../lib/scanner/ssrf';
import { ScanFetchError } from '../lib/scanner/fetchErrors';
import { SCANNER_USER_AGENT } from '../lib/scanner/identity';
import { parseScannerDenylist, isDenylistedHost } from '../lib/scanner/denylist';
import { validateScannerEnv } from '../lib/server/env';

const REPORT = { meta: { scanId: 's1' }, summary: { score: 90 }, findings: [], disclaimers: [] };

beforeEach(() => {
  resetQuota();
  vi.stubEnv('SCAN_BURST_MAX', '1000'); // the burst limiter is not what these tests are about
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

/** Whether one more scan from the same viewer still fits after the call (quota refunded or not). */
async function scansLeftAfter(url: unknown, err?: unknown, validateErr?: unknown): Promise<number> {
  if (validateErr) m.validate.mockRejectedValue(validateErr);
  if (err) m.runScan.mockRejectedValue(err);
  const viewer = freshIp();
  await callScan({ url }, { viewer });
  // Burn the remaining slots with quick successes, then count how many were accepted.
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
  let ok = 0;
  for (let i = 0; i < LIMIT + 2; i++) {
    const r = await callScan({ url: `https://${uniqueSite()}` }, { viewer });
    if (r.status === 200) ok += 1;
  }
  return ok;
}

describe('free scan quota accounting', () => {
  it.each([
    ['invalid URL', 'ftp://nope', undefined, 400, 'INVALID_URL'],
    [
      'SSRF guard',
      'http://10.0.0.1/',
      new SsrfBlockedError('Target IP is not allowed'),
      400,
      'SSRF_BLOCKED',
    ],
    ['DNS not found', 'https://nx.invalid', new DnsNotFoundError(), 400, 'DNS_NOT_FOUND'],
    ['denylisted', 'https://opted-out.test', new TargetDenylistedError(), 403, 'TARGET_DENYLISTED'],
  ])('%s is rejected before any fetch and is refunded', async (_n, url, err, status, code) => {
    if (err) m.validate.mockRejectedValue(err);
    const res = await callScan({ url });
    expect(res.status).toBe(status);
    expect(res.body.code).toBe(code);
    expect(m.runScan).not.toHaveBeenCalled(); // no outbound fetch happened
    m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  });

  it('a refunded rejection leaves all slots; a failed scan costs one', async () => {
    expect(await scansLeftAfter('ftp://nope')).toBe(LIMIT);
    expect(
      await scansLeftAfter(
        'https://x.test',
        new ScanFetchError(504, 'TARGET_TIMEOUT', 'timed out'),
      ),
    ).toBe(LIMIT - 1);
  });

  it.each([
    ['success', undefined, 200],
    ['504 timeout', new ScanFetchError(504, 'TARGET_TIMEOUT', 'timed out'), 504],
    ['502 unreachable', new ScanFetchError(502, 'TARGET_UNREACHABLE', 'refused'), 502],
    [
      'robots.txt refusal (robots.txt was fetched from the target)',
      new SsrfBlockedError('Disallowed by robots.txt'),
      400,
    ],
    [
      'redirect to a private address (after the first fetch)',
      new SsrfBlockedError('Target resolves to a blocked address'),
      400,
    ],
    ['unexpected crash', new Error('boom'), 500],
  ])('%s counts toward the quota', async (_n, err, status) => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'log').mockImplementation(() => {});
    if (err) m.runScan.mockRejectedValue(err);
    const viewer = freshIp();
    const res = await callScan({ url: `https://${uniqueSite()}` }, { viewer });
    expect(res.status).toBe(status);
    m.runScan.mockReset().mockResolvedValue(REPORT);
    let ok = 0;
    for (let i = 0; i < LIMIT + 1; i++)
      if ((await callScan({ url: `https://${uniqueSite()}` }, { viewer })).status === 200) ok += 1;
    expect(ok).toBe(LIMIT - 1); // all slots minus the one this call used
  });
});

describe('scanner identity and robots.txt cache', () => {
  it('has one shared ShipbadgeBot user agent', () => {
    expect(SCANNER_USER_AGENT).toBe('ShipbadgeBot/1.0 (+https://shipbadge.com/bot)');
  });
});

describe('SCANNER_DENYLIST', () => {
  const base = { NODE_ENV: 'test', QUOTA_HMAC_KEY: 'k'.repeat(48) };

  it('parses hostnames and suffixes, normalising case, wildcards, dots, scheme, port and trailing slash', () => {
    expect(
      parseScannerDenylist(
        ' Example.com, .Foo.org ,*.bar.net,baz.io. ,, https://Url.example/ ,port.example:8443,https://both.example:443/',
      ),
    ).toEqual({
      entries: [
        'example.com',
        'foo.org',
        'bar.net',
        'baz.io',
        'url.example',
        'port.example',
        'both.example',
      ],
      invalid: [],
    });
    expect(parseScannerDenylist(undefined)).toEqual({ entries: [], invalid: [] });
  });

  it('drops single-label entries, paths, queries, credentials and junk instead of throwing', () => {
    const r = parseScannerDenylist(
      'com,localhost,example.com/path,a.com?x=1,u:p@a.com,has space.com,-bad.com,ok.com',
    );
    expect(r.entries).toEqual(['ok.com']);
    expect(r.invalid).toHaveLength(7);
  });

  it('never crashes startup: validateScannerEnv succeeds and a warning names the dropped entries', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubEnv('SCANNER_DENYLIST', 'ok.com,http://bad/path,com,has space');
    expect(() =>
      validateScannerEnv({ ...base, SCANNER_DENYLIST: 'ok.com,http://bad/path,com' } as never),
    ).not.toThrow();
    expect(() => validateScannerEnv()).not.toThrow();
    expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(
      /SCANNER_DENYLIST: ignoring/,
    );
    expect(isDenylistedHost('ok.com')).toBe(true);
    expect(isDenylistedHost('anything.com')).toBe(false); // "com" was dropped, not applied
    vi.unstubAllEnvs();
  });

  describe('matching', () => {
    afterEach(() => vi.unstubAllEnvs());
    it('denies the host and its subdomains, not lookalikes; empty list denies nothing', () => {
      expect(isDenylistedHost('opted-out.test')).toBe(false);
      vi.stubEnv('SCANNER_DENYLIST', 'opted-out.test,.other.org');
      expect(isDenylistedHost('opted-out.test')).toBe(true);
      expect(isDenylistedHost('WWW.Opted-Out.test.')).toBe(true);
      expect(isDenylistedHost('x.y.other.org')).toBe(true);
      expect(isDenylistedHost('notopted-out.test')).toBe(false);
      expect(isDenylistedHost('opted-out.test.evil.com')).toBe(false);
    });

    it('the SSRF guard rejects a denylisted target with TargetDenylistedError before any DNS or fetch', async () => {
      const actual =
        await vi.importActual<typeof import('../lib/scanner/ssrf')>('../lib/scanner/ssrf');
      vi.stubEnv('SCANNER_DENYLIST', 'opted-out.test');
      expect(() => actual.assertPublicHttpUrl('https://sub.opted-out.test/x')).toThrow(
        actual.TargetDenylistedError,
      );
      await expect(actual.validateScanTarget('https://opted-out.test')).rejects.toBeInstanceOf(
        actual.TargetDenylistedError,
      );
      expect(() => actual.assertPublicHttpUrl('https://fine.test/')).not.toThrow();
    });
  });
});

describe('abuse-trail log line', () => {
  let log: { mock: { calls: unknown[][] }; mockClear: () => void };
  const lines = () =>
    log.mock.calls
      .map((c) => String(c[0]))
      .filter((l) => l.includes('"event":"scan_request"'))
      .map((l) => JSON.parse(l));

  beforeEach(() => {
    log = vi.spyOn(console, 'log').mockImplementation(() => {});
  });

  it('logs one structured line per request: hostname only, status/code, duration, cpuMs, no IP', async () => {
    await callScan(
      { url: 'https://Secret.example.com/private/path?token=abc123' },
      { viewer: '203.0.113.77:5555' },
    );
    const l = lines();
    expect(l).toHaveLength(1);
    expect(l[0]).toMatchObject({
      event: 'scan_request',
      mode: 'free',
      host: 'secret.example.com',
      status: 200,
      code: 'OK',
    });
    expect(typeof l[0].durationMs).toBe('number');
    expect(typeof l[0].cpuMs).toBe('number');
    expect(Object.keys(l[0]).sort()).toEqual([
      'addr',
      'code',
      'cpuMs',
      'durationMs',
      'event',
      'host',
      'mode',
      'status',
      'xffHops',
    ]);
    // Which header gave the client address and how long the proxy chain was: never the address.
    expect(l[0].addr).toBe('viewer');
    expect(l[0].xffHops).toBe(0);
    expect(JSON.stringify(l[0])).not.toMatch(/private|token|abc123|pw|203\.0\.113/);
  });

  it('logs the error code for rejected and failed scans', async () => {
    m.validate.mockRejectedValue(new SsrfBlockedError('x'));
    await callScan({ url: 'http://169.254.169.254/latest' });
    expect(lines()[0]).toMatchObject({
      host: '169.254.169.254',
      status: 400,
      code: 'SSRF_BLOCKED',
    });
  });

  it('logs quota 429s and malformed bodies, hostname only when parseable', async () => {
    const viewer = '203.0.113.5:1';
    // distinct hosts: one network may take only a few live scans of any one target a day
    for (let i = 0; i < LIMIT; i++)
      await callScan({ url: `https://filler-${i}.example/secret?x=1` }, { viewer });
    log.mockClear();
    await callScan({ url: 'https://Limited.example/secret?x=1' }, { viewer });
    await callScan('{"url": nope', { raw: true });
    const l = lines();
    expect(l).toHaveLength(2);
    expect(l[0]).toMatchObject({
      mode: 'free',
      host: 'limited.example',
      status: 429,
      code: 'RATE_LIMITED',
    });
    expect(l[1]).toMatchObject({ mode: 'free', host: 'none', status: 400, code: 'INVALID_URL' });
    expect(JSON.stringify(l)).not.toMatch(/secret|x=1/);
  });
});
