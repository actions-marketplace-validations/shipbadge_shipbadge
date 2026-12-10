/** POST /api/share, the scan response's shareToken, and the /r/{id} data path, against the fake database. */
import { randomBytes } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { POST, GET, MAX_SHARE_BODY_BYTES } from '../app/api/share/route';
import { callScan, freshIp, resetQuota } from './helpers/scanRoute';
import { loadSharedReport } from '../lib/server/sharedReport';
import { mintShareToken, SHARE_TOKEN_TTL_SEC } from '../lib/server/shareToken';
import { buildMockScanReport } from '../lib/ui/mockScanReport';
import type { FakeScanDb } from './helpers/fakeScanDb';
import { unavailable } from './helpers/fakeScanDb';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const SHARE_KEY = randomBytes(48).toString('base64url');
const HOST = 'shared-site.test';
let db: FakeScanDb;
const report = () => ({
  ...buildMockScanReport(`https://${HOST}/`),
});

function share(body: unknown, opts: { viewer?: string | null; raw?: boolean } = {}) {
  const headers = new Headers({ 'content-type': 'application/json' });
  if (opts.viewer !== null) headers.set('cloudfront-viewer-address', opts.viewer ?? freshIp());
  return POST(
    new Request('http://localhost/api/share', {
      method: 'POST',
      headers,
      body: opts.raw ? String(body) : JSON.stringify(body),
    }),
  );
}
const token = (host = HOST, now = Date.now()) => mintShareToken(host, now, SHARE_KEY)!;
const cacheIt = (host = HOST) =>
  db.cache.set(`${host}|quick`, { report: report(), at: Date.now() });

beforeEach(() => {
  db = resetQuota();
  vi.stubEnv('SHARE_HMAC_KEY', SHARE_KEY);
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'log').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(report());
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('shareToken in the scan response', () => {
  it('a fresh scan of a home page and a cache hit both carry a token that verifies for that site', async () => {
    const first = await callScan({ url: `https://${HOST}/` });
    expect(first.status).toBe(200);
    expect(typeof first.body.shareToken).toBe('string');
    const second = await callScan({ url: `https://${HOST}/` });
    expect(second.body.cached).toBe(true);
    expect(typeof second.body.shareToken).toBe('string');
    const res = await share({ shareToken: second.body.shareToken });
    expect(res.status).toBe(201);
  });

  it('no token for a page that is not cached (a path), or when sharing is off', async () => {
    const withPath = await callScan({ url: `https://${HOST}/some/page` });
    expect(withPath.status).toBe(200);
    expect(withPath.body.shareToken).toBeUndefined();
    vi.stubEnv('SHARE_HMAC_KEY', '');
    const off = await callScan({ url: 'https://other-site.test/' });
    expect(off.status).toBe(200);
    expect(off.body.shareToken).toBeUndefined();
  });

  it('a weak or missing key never breaks a scan', async () => {
    vi.stubEnv('SHARE_HMAC_KEY', 'too-short');
    const r = await callScan({ url: 'https://weak-key.test/' });
    expect(r.status).toBe(200);
    expect(r.body.success).toBe(true);
  });
});

describe('POST /api/share', () => {
  it('creates a link from a valid token: the stored report is the cached one, without the scan id', async () => {
    cacheIt();
    const res = await share({ shareToken: token() });
    expect(res.status).toBe(201);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = await res.json();
    expect(body).toMatchObject({ success: true });
    expect(body.id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(body.path).toBe(`/r/${body.id}`);
    const days = (Date.parse(body.expiresAt) - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(29.9);
    expect(db.calls.shareCreate[0]).toMatchObject({ host: HOST, ttlDays: 30, dailyCap: 10 });

    const looked = await loadSharedReport(body.id);
    expect(looked.state).toBe('ok');
    if (looked.state === 'ok') {
      expect(looked.report.meta.targetUrl).toBe(`https://${HOST}/`);
      expect('scanId' in looked.report.meta).toBe(false);
    }
  });

  it('ids are random: two shares of one report differ', async () => {
    cacheIt();
    const a = await (await share({ shareToken: token() }, { viewer: '203.0.113.9:1' })).json();
    const b = await (await share({ shareToken: token() }, { viewer: '203.0.113.9:1' })).json();
    expect(a.id).not.toBe(b.id);
  });

  it('never accepts a client-supplied report: it is ignored, and a body without a token is refused', async () => {
    const forged = { summary: { score: 100 }, findings: [] };
    const noToken = await share({ report: forged, scanId: 'x' });
    expect(noToken.status).toBe(400);
    expect((await noToken.json()).code).toBe('INVALID_SHARE');
    expect(db.calls.shareCreate).toHaveLength(0);

    // with a valid token the forged body is never read: the cached report is what gets shared
    cacheIt();
    const res = await share({ shareToken: token(), report: forged });
    expect(res.status).toBe(201);
    const { id } = await res.json();
    const looked = await loadSharedReport(id);
    expect(looked.state === 'ok' && looked.report.summary.score).toBe(report().summary.score);
    // the DB call has no place to put a report
    expect(Object.keys(db.calls.shareCreate[0]).sort()).toEqual([
      'dailyCap',
      'host',
      'id',
      'ipKey',
      'ttlDays',
    ]);
  });

  it.each([
    [
      'a token for another key',
      () => mintShareToken(HOST, Date.now(), randomBytes(48).toString('base64url')),
    ],
    ['garbage', () => 'not-a-token'],
    ['a number', () => 7],
    ['nothing', () => undefined],
  ])('400 for %s', async (_n, make) => {
    cacheIt();
    const res = await share({ shareToken: make() });
    expect(res.status).toBe(400);
    expect(db.calls.shareCreate).toHaveLength(0);
  });

  it('410 when the token is too old, and when the cached report is gone', async () => {
    cacheIt();
    const old = token(HOST, Date.now() - (SHARE_TOKEN_TTL_SEC + 60) * 1000);
    const expired = await share({ shareToken: old });
    expect(expired.status).toBe(410);
    expect((await expired.json()).code).toBe('SHARE_EXPIRED');
    db.cache.clear();
    const gone = await share({ shareToken: token() });
    expect(gone.status).toBe(410);
  });

  it('503 SHARING_OFF without a key, and the database is not touched', async () => {
    const t = token();
    vi.stubEnv('SHARE_HMAC_KEY', '');
    const res = await share({ shareToken: t });
    expect(res.status).toBe(503);
    expect((await res.json()).code).toBe('SHARING_OFF');
    expect(db.calls.shareCreate).toHaveLength(0);
  });

  it('daily cap per client: the 11th link in a day is 429 SHARE_LIMIT with Retry-After', async () => {
    cacheIt();
    const viewer = '203.0.113.50:1';
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    for (let i = 0; i < 10; i++)
      expect((await share({ shareToken: token() }, { viewer })).status).toBe(201);
    const over = await share({ shareToken: token() }, { viewer });
    expect(over.status).toBe(429);
    expect((await over.json()).code).toBe('SHARE_LIMIT');
    expect(Number(over.headers.get('retry-after'))).toBeGreaterThan(0);
    expect((await share({ shareToken: token() }, { viewer: '203.0.113.51:1' })).status).toBe(201);
  });

  it('burst limit per client, before any database call', async () => {
    cacheIt();
    const viewer = '203.0.113.60:1';
    const seen: number[] = [];
    for (let i = 0; i < 8; i++)
      seen.push((await share({ shareToken: token() }, { viewer })).status);
    expect(seen.slice(0, 6).every((s) => s === 201)).toBe(true);
    expect(seen[6]).toBe(429);
    expect(db.calls.shareCreate).toHaveLength(6);
  });

  it('413 for a big body, 503 without a client address, 503 when the database is down', async () => {
    cacheIt();
    expect((await share('x'.repeat(MAX_SHARE_BODY_BYTES + 1), { raw: true })).status).toBe(413);
    expect((await share({ shareToken: token() }, { viewer: null })).status).toBe(503);
    db.failWith = unavailable();
    const down = await share({ shareToken: token() });
    expect(down.status).toBe(503);
    expect((await down.json()).code).toBe('SHARE_BUSY');
  });

  it('GET is 405', async () => {
    expect(GET().status).toBe(405);
  });
});

describe('shared report lookup', () => {
  it('unknown, malformed and expired ids are "missing"; a down database is "unavailable"', async () => {
    cacheIt();
    const { id } = await (await share({ shareToken: token() })).json();
    expect((await loadSharedReport(id)).state).toBe('ok');
    expect((await loadSharedReport('A'.repeat(22))).state).toBe('missing');
    expect((await loadSharedReport('../../etc/passwd')).state).toBe('missing');
    expect(db.calls.shareGet).not.toContain('../../etc/passwd');
    // expiry: after 30 days the link is gone
    const row = db.shared.get(id)!;
    db.shared.set(id, { ...row, expiresAt: new Date(Date.now() - 1000).toISOString() });
    expect((await loadSharedReport(id)).state).toBe('missing');
  });

  it('a database failure is "unavailable", not "missing"', async () => {
    db.failWith = unavailable();
    expect((await loadSharedReport('A'.repeat(22))).state).toBe('unavailable');
  });

  it('a stored row that is not a report is missing', async () => {
    db.shared.set('B'.repeat(22), {
      host: HOST,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1e9).toISOString(),
      report: { nope: true },
    });
    expect((await loadSharedReport('B'.repeat(22))).state).toBe('missing');
  });
});
