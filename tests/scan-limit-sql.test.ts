/**
 * The per-visitor daily limit end to end: the real scan route, the real Data API client wrapper
 * (createScanDb) and the real migration SQL on an in-process Postgres (PGlite). Only the scan
 * engine and the DNS check are stubbed. The other route tests use an in-memory fake of scan_begin;
 * this one proves the route, the RPC argument names and the SQL agree on the limit, and shows what
 * the limit is keyed on (the client address), which is how a visitor got more live scans than the
 * limit in the Dec 12 review.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createScanDb, setScanDbForTests, type ScanDb } from '../lib/server/db';
import { resetBurst } from '../lib/server/burst';
import { resetRefusals } from '../lib/server/refusal';
import { getScannerEnv } from '../lib/server/env';
import { prewarmExamples } from '../lib/server/prewarm';
import { DEFAULT_SCAN_DAILY_LIMIT as LIMIT } from '../lib/limits';
import { callScan, uniqueSite } from './helpers/scanRoute';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const dir = join(__dirname, '..', 'migrations');
let pg: PGlite;
let db: ScanDb;

/** The Data API's rpc(): call public.<fn> with named arguments, as PostgREST does. */
async function rpc(fn: string, args: Record<string, unknown>) {
  const names = Object.keys(args);
  const isJson = (v: unknown) => v !== null && typeof v === 'object';
  const params = names.map((k) => (isJson(args[k]) ? JSON.stringify(args[k]) : args[k]));
  const list = names
    .map((k, i) => `${k} => $${i + 1}${isJson(args[k]) ? '::jsonb' : ''}`)
    .join(', ');
  try {
    const r = await pg.query<{ r: unknown }>(`select public.${fn}(${list}) as r`, params);
    return { data: r.rows[0]?.r ?? null, error: null };
  } catch (error) {
    return { data: null, error: { code: (error as { code?: string }).code ?? 'XX000' } };
  }
}

const site = () => `https://${uniqueSite()}/`;
let log: { mock: { calls: unknown[][] } };
const scanLines = () =>
  log.mock.calls
    .map((c) => String(c[0]))
    .filter((l) => l.includes('"event":"scan_request"'))
    .map((l) => JSON.parse(l));

beforeAll(async () => {
  pg = new PGlite();
  await pg.exec(`create role anon nologin; create role authenticated nologin; create role service_role nologin;
                 grant usage on schema public to anon, authenticated, service_role;`);
  for (const f of readdirSync(dir)
    .filter((n) => n.endsWith('.sql'))
    .sort())
    await pg.exec(readFileSync(join(dir, f), 'utf8'));
});
afterAll(async () => {
  setScanDbForTests(undefined);
  await pg.close();
});

beforeEach(async () => {
  await pg.exec(
    'truncate scan.quota_day, scan.global_day, scan.target_day, scan.scan_request, scan.scan_cache',
  );
  db = createScanDb(rpc, { firstMs: 10_000, callMs: 10_000 });
  setScanDbForTests(db);
  resetBurst();
  resetRefusals();
  log = vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  // The burst limiter is tested elsewhere; here requests come faster than a person would send them.
  vi.stubEnv('SCAN_BURST_MAX', '1000');
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockImplementation(async (u: string) => ({
    meta: { scanId: `s-${Math.random()}`, targetUrl: u, scannedUrl: u, mode: 'quick' },
    summary: { score: 90 },
    findings: [],
    disclaimers: [],
  }));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('per-visitor daily limit on the real SQL', () => {
  it(`allows ${LIMIT} live scans from one visitor, then 429 RATE_LIMITED; ports and forged headers change nothing`, async () => {
    for (let i = 0; i < LIMIT; i++) {
      const r = await callScan(
        { url: site() },
        {
          viewer: `203.0.113.9:${5000 + i}`,
          headers: {
            'x-forwarded-for': `10.9.9.${i}, 1.1.1.1, 2.2.2.2, 3.3.3.3`,
            'true-client-ip': `9.9.9.${i}`,
          },
        },
      );
      expect(r.status, `scan ${i + 1}`).toBe(200);
      expect(r.body.cached).toBeUndefined();
    }
    const over = await callScan({ url: site() }, { viewer: '203.0.113.9:6000' });
    expect(over.status).toBe(429);
    expect(over.body.code).toBe('RATE_LIMITED');
    expect(Number(over.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(m.runScan).toHaveBeenCalledTimes(LIMIT);
    // The log line says which header keyed the request, never the address.
    expect(scanLines()[0]).toMatchObject({ addr: 'viewer', xffHops: 4 });
    expect(JSON.stringify(scanLines())).not.toMatch(/203\.0\.113/);
  });

  it('after the limit a cached home page is still served free; an uncached site is refused', async () => {
    const viewer = { viewer: '203.0.113.10:1' };
    const cachedSite = site();
    expect((await callScan({ url: cachedSite }, { viewer: '198.51.100.200:1' })).status).toBe(200);
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: site() }, viewer)).status).toBe(200);
    expect((await callScan({ url: site() }, viewer)).status).toBe(429);
    const free = await callScan({ url: cachedSite }, viewer);
    expect(free.status).toBe(200);
    expect(free.body.cached).toBe(true);
    expect((await callScan({ url: site() }, viewer)).status).toBe(429);
  });

  it('pre-warmed example sites are free cache hits that never spend the allowance', async () => {
    const results = await prewarmExamples(getScannerEnv(), db);
    expect(results.every((r) => r.outcome === 'cached')).toBe(true);
    const viewer = { viewer: '203.0.113.11:1' };
    for (let i = 0; i < 3; i++) {
      const ex = await callScan({ url: 'https://example.com/' }, viewer);
      expect(ex.body.cached).toBe(true);
    }
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: site() }, viewer)).status).toBe(200);
    expect((await callScan({ url: site() }, viewer)).status).toBe(429);
    expect((await callScan({ url: 'https://expired.badssl.com/' }, viewer)).body.cached).toBe(true);
  });

  it('MCP scan_site spends the same allowance as POST /api/scan', async () => {
    const viewer = '203.0.113.12:1';
    for (let i = 0; i < LIMIT; i++)
      expect((await callScan({ url: site() }, { viewer })).status).toBe(200);
    const { POST } = await import('../app/api/mcp/route');
    const res = await POST(
      new Request('http://localhost/api/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'cloudfront-viewer-address': viewer,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'scan_site', arguments: { url: site() } },
        }),
      }),
    );
    const body = await res.json();
    expect(body.result.isError).toBe(true);
    expect(body.result.structuredContent.error.code).toBe('RATE_LIMITED');
    expect(m.runScan).toHaveBeenCalledTimes(LIMIT);
  });
});

describe('what the limit is keyed on (the Dec 12 review got a 4th live scan at a limit of 3)', () => {
  it('reproduction: one person reaching the site over IPv4 and over IPv6 gets one allowance per address', async () => {
    const v4 = { viewer: '203.0.113.20:1' };
    const v6 = { viewer: '2001:db8:20:1::5:443' };
    for (let i = 0; i < LIMIT; i++) expect((await callScan({ url: site() }, v4)).status).toBe(200);
    expect((await callScan({ url: site() }, v4)).status).toBe(429);
    // Same person, other address family: a separate client key and a separate network key.
    expect((await callScan({ url: site() }, v6)).status).toBe(200);
  });

  it('reproduction: an egress that rotates addresses gets a fresh allowance per address, bounded only by the network limit', async () => {
    const env = getScannerEnv();
    let live = 0;
    for (let i = 1; i <= env.SCAN_DAILY_LIMIT_WIDE + 5; i++) {
      // One request per address, all in one /24 (a NAT pool, a cloud egress, a proxy in front).
      const r = await callScan({ url: site() }, { viewer: `198.51.100.${i % 250}:1` });
      if (r.status === 200 && !r.body.cached) live += 1;
    }
    expect(live).toBe(env.SCAN_DAILY_LIMIT_WIDE);
  });

  it('fixed: an internal hop at the X-Forwarded-For client slot is never a client key (it changed per request)', async () => {
    // No viewer header and a proxy chain one hop longer than the measured one: the 4th-from-end
    // entry is an internal hop whose address differs per request. Keying on it gave every request
    // a fresh allowance; now the request is refused as "no usable client address".
    for (let i = 0; i < LIMIT + 2; i++) {
      const r = await callScan(
        { url: site() },
        { viewer: null, headers: { 'x-forwarded-for': `203.0.113.30, 10.1.2.${i}, a, b, c` } },
      );
      expect(r.status).toBe(503);
      expect(r.body.code).toBe('SCANNER_BUSY');
    }
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('fixed: a private viewer address is not trusted; the real client from X-Forwarded-For is limited', async () => {
    for (let i = 0; i < LIMIT; i++) {
      const r = await callScan(
        { url: site() },
        {
          viewer: `10.0.${i}.1:443`,
          headers: { 'x-forwarded-for': '203.0.113.31, 10.0.0.1, 10.0.0.2, 10.0.0.3' },
        },
      );
      expect(r.status).toBe(200);
    }
    const over = await callScan(
      { url: site() },
      {
        viewer: '10.0.99.1:443',
        headers: { 'x-forwarded-for': '203.0.113.31, 10.0.0.1, 10.0.0.2, 10.0.0.3' },
      },
    );
    expect(over.status).toBe(429);
    expect(scanLines().at(-1)).toMatchObject({ addr: 'xff' });
  });
});
