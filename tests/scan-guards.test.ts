/** Cheap request guards (body size, URL length), the in-flight cap, and config errors, all in the route. */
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

const REPORT = { meta: { scanId: 's1' }, summary: { score: 90 }, findings: [], disclaimers: [] };
let log: { mock: { calls: unknown[][] } };
let warn: { mock: { calls: unknown[][] } };
const lines = () =>
  log.mock.calls
    .map((c) => String(c[0]))
    .filter((l) => l.includes('"event":"scan_request"'))
    .map((l) => JSON.parse(l));

beforeEach(() => {
  resetQuota();
  log = vi.spyOn(console, 'log').mockImplementation(() => {});
  warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

async function post(init: {
  body?: BodyInit | null;
  headers?: Record<string, string>;
  duplex?: boolean;
}) {
  const { POST } = await import('../app/api/scan/route');
  const res = await POST(
    new Request('http://localhost/api/scan', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'cloudfront-viewer-address': freshIp(),
        ...init.headers,
      },
      body: init.body,
      ...(init.duplex ? { duplex: 'half' } : {}),
    } as RequestInit),
  );
  return { status: res.status, body: await res.json() };
}

describe('body size', () => {
  it('a declared Content-Length over 4 KB is 413 before anything is read', async () => {
    const res = await post({
      body: '{"url":"example.com"}',
      headers: { 'content-length': '5000' },
    });
    expect(res.status).toBe(413);
    expect(res.body).toEqual({
      success: false,
      error: expect.any(String),
      code: 'PAYLOAD_TOO_LARGE',
    });
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('a body over 4 KB with no usable Content-Length is cut off by the stream cap', async () => {
    const big = JSON.stringify({ url: 'example.com', pad: 'x'.repeat(10_000) });
    const res = await post({ body: big, headers: { 'content-length': '10' } });
    expect(res.status).toBe(413);
    expect(res.body.code).toBe('PAYLOAD_TOO_LARGE');
  });

  it('a chunked stream with no Content-Length is capped too, and stops being read', async () => {
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1024;
        controller.enqueue(new Uint8Array(1024).fill(120));
        if (pulled > 1_000_000) controller.close(); // would run for ~1 MB if nobody stopped it
      },
    });
    const res = await post({ body: stream, duplex: true });
    expect(res.status).toBe(413);
    expect(pulled).toBeLessThan(64 * 1024);
  });

  it('413 is cheap: no quota is spent (the same viewer still gets its full allowance)', async () => {
    const viewer = '203.0.113.50:1';
    for (let i = 0; i < 5; i++) {
      const r = await post({
        body: 'x'.repeat(5000),
        headers: { 'cloudfront-viewer-address': viewer },
      });
      expect(r.status).toBe(413);
    }
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(429);
  });

  it('a body just under the cap works', async () => {
    const res = await post({ body: JSON.stringify({ url: 'example.com', pad: 'x'.repeat(3000) }) });
    expect(res.status).toBe(200);
  });

  it('logs the refusal', async () => {
    await post({ body: 'x'.repeat(5000) });
    expect(lines()[0]).toMatchObject({ status: 413, code: 'PAYLOAD_TOO_LARGE', host: 'none' });
  });
});

describe('URL length', () => {
  it('a URL over 2048 characters is 400 INVALID_URL and spends no quota', async () => {
    const viewer = '203.0.113.60:1';
    const long = `https://example.com/${'a'.repeat(2100)}`;
    for (let i = 0; i < 5; i++) {
      const r = await callScan({ url: long }, { viewer });
      expect(r.status).toBe(400);
      expect(r.body.code).toBe('INVALID_URL');
    }
    for (let i = 0; i < 3; i++)
      expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
    expect(m.validate).toHaveBeenCalledTimes(3);
  });
});

describe('in-flight cap', () => {
  it('beyond SCAN_MAX_INFLIGHT: 503 SCANNER_BUSY, Retry-After 5, no quota spent, a logged line', async () => {
    vi.stubEnv('SCAN_MAX_INFLIGHT', '2');
    const release: (() => void)[] = [];
    m.runScan.mockImplementation(
      () => new Promise((resolve) => release.push(() => resolve(REPORT))),
    );

    const a = callScan({ url: 'a.test' });
    const b = callScan({ url: 'b.test' });
    await vi.waitFor(() => expect(release).toHaveLength(2));

    const viewer = '203.0.113.70:1';
    const busy = await callScan({ url: 'c.test' }, { viewer });
    expect(busy.status).toBe(503);
    expect(busy.body).toEqual({
      success: false,
      error: expect.any(String),
      code: 'SCANNER_BUSY',
      reason: 'busy',
    });
    expect(busy.headers.get('retry-after')).toBe('5');
    expect(lines().at(-1)).toMatchObject({ status: 503, code: 'SCANNER_BUSY', host: 'c.test' });
    expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/"event":"scan_busy"/);

    release.forEach((r) => r());
    m.runScan.mockReset().mockResolvedValue(REPORT);
    expect((await a).status).toBe(200);
    expect((await b).status).toBe(200);

    // The refused request spent nothing: this viewer still has all its scans.
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(200);
    expect((await callScan({ url: uniqueSite() }, { viewer })).status).toBe(429);
  });

  it('slots are released after a failure, so the cap does not leak', async () => {
    vi.stubEnv('SCAN_MAX_INFLIGHT', '1');
    m.runScan.mockRejectedValue(new Error('boom'));
    for (let i = 0; i < 4; i++) expect((await callScan({ url: 'x.test' })).status).not.toBe(503);
  });
});

describe('configuration errors', () => {
  it('answer with a JSON 500 and a log line instead of throwing', async () => {
    vi.stubEnv('SCAN_HARD_TIMEOUT_MS', '1000');
    vi.stubEnv('SCAN_DEADLINE_MS', '2000');
    const res = await callScan({ url: 'example.com' });
    expect(res.status).toBe(500);
    expect(res.body).toEqual({ success: false, error: expect.any(String), code: 'SCAN_FAILED' });
    expect(res.text).not.toMatch(/SCAN_HARD_TIMEOUT_MS/); // detail stays server-side
    expect(lines().at(-1)).toMatchObject({ status: 500, code: 'SCAN_FAILED' });
  });
});
