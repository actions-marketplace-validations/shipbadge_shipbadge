/** POST /api/share, the scan response's shareToken, share_delete and the /r/{id} data path, against the fake database. */
import { randomBytes } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { POST, GET, MAX_SHARE_BODY_BYTES } from '../app/api/share/route';
import {
  POST as shareDelete,
  GET as shareDeleteGet,
} from '../app/api/maintenance/share-delete/route';
import { callScan, freshIp, resetQuota } from './helpers/scanRoute';
import { loadSharedReport } from '../lib/server/sharedReport';
import { mintShareToken, SHARE_TOKEN_TTL_SEC } from '../lib/server/shareToken';
import { buildMockScanReport } from '../lib/ui/mockScanReport';
import { SECRET_HIDDEN_EVIDENCE } from '../lib/ui/sharedReport';
import { SITE_URL } from '../lib/site';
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
const SID = 'scan-aaaa-1111';
let db: FakeScanDb;

const report = (scanId = SID, host = HOST) => {
  const r = buildMockScanReport(`https://${host}/`);
  r.meta.scanId = scanId;
  return r;
};

function share(
  body: unknown,
  opts: {
    viewer?: string | null;
    raw?: boolean;
    type?: string | null;
    origin?: string;
  } = {},
) {
  const headers = new Headers();
  if (opts.type !== null) headers.set('content-type', opts.type ?? 'application/json');
  if (opts.viewer !== null) headers.set('cloudfront-viewer-address', opts.viewer ?? freshIp());
  if (opts.origin !== undefined) headers.set('origin', opts.origin);
  return POST(
    new Request('http://localhost/api/share', {
      method: 'POST',
      headers,
      body: opts.raw ? String(body) : JSON.stringify(body),
    }),
  );
}
const token = (host = HOST, sid = SID, now = Date.now()) =>
  mintShareToken(host, sid, 'quick', now, SHARE_KEY)!;
const cacheIt = (host = HOST, sid = SID, at = Date.now()) =>
  db.cache.set(`${host}|quick`, { report: report(sid, host), at });

beforeEach(() => {
  db = resetQuota();
  vi.stubEnv('SHARE_HMAC_KEY', SHARE_KEY);
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'log').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockImplementation(async (u: string) => report(SID, new URL(u).hostname));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe('shareToken in the scan response', () => {
  it('a fresh scan of a home page and a cache hit both carry a token bound to that report', async () => {
    const first = await callScan({ url: `https://${HOST}/` });
    expect(first.status).toBe(200);
    expect(typeof first.body.shareToken).toBe('string');
    const second = await callScan({ url: `https://${HOST}/` });
    expect(second.body.cached).toBe(true);
    const res = await share({ shareToken: second.body.shareToken });
    expect(res.status).toBe(201);
    expect(db.calls.shareCreate[0]).toMatchObject({ host: HOST, scanId: SID });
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

  it('no token when the scan outcome could not be recorded (nothing is cached to share)', async () => {
    db.finish = async () => {
      throw unavailable();
    };
    const r = await callScan({ url: 'https://unrecorded.test/' });
    expect(r.status).toBe(200);
    expect(r.body.success).toBe(true);
    expect(r.body.shareToken).toBeUndefined();
  });

  it('a weak key or a bad SHARE_DAILY_LIMIT never breaks a scan', async () => {
    vi.stubEnv('SHARE_HMAC_KEY', 'too-short');
    vi.stubEnv('SHARE_DAILY_LIMIT', 'not-a-number');
    vi.stubEnv('SHARE_GLOBAL_DAILY_CAP', '-5');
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
    expect(db.calls.shareCreate[0]).toMatchObject({
      host: HOST,
      ttlDays: 30,
      clientCap: 10,
      wideCap: 30,
      globalCap: 300,
    });
    const looked = await loadSharedReport(body.id);
    expect(looked.state).toBe('ok');
    if (looked.state === 'ok') {
      expect(looked.report.meta.targetUrl).toBe(`https://${HOST}/`);
      expect('scanId' in looked.report.meta).toBe(false);
    }
  });

  it('sharing the same scan again returns the same link and counts nothing more', async () => {
    cacheIt();
    const viewer = '203.0.113.9:1';
    const a = await (await share({ shareToken: token() }, { viewer })).json();
    const b = await (await share({ shareToken: token() }, { viewer })).json();
    expect(b.id).toBe(a.id);
    expect(db.shared.size).toBe(1);
    expect([...db.shares.values()]).toEqual([1]);
  });

  it('a new scan of the same host is a new link', async () => {
    cacheIt(HOST, 'scan-aaaa-1111');
    const a = await (await share({ shareToken: token(HOST, 'scan-aaaa-1111') })).json();
    cacheIt(HOST, 'scan-bbbb-2222');
    const b = await (await share({ shareToken: token(HOST, 'scan-bbbb-2222') })).json();
    expect(b.id).not.toBe(a.id);
  });

  it('410 SHARE_REPLACED when a newer scan has replaced the cached report the token was made for', async () => {
    cacheIt(HOST, 'scan-aaaa-1111');
    const old = token(HOST, 'scan-aaaa-1111');
    cacheIt(HOST, 'scan-bbbb-2222'); // someone else scanned the site since
    const res = await share({ shareToken: old });
    expect(res.status).toBe(410);
    const body = await res.json();
    expect(body.code).toBe('SHARE_REPLACED');
    expect(body.error).toBe('This result was replaced by a newer scan, please rescan.');
    expect(db.shared.size).toBe(0);
  });

  it('410 for a cached report older than the maximum age (a stale row)', async () => {
    cacheIt(HOST, SID, Date.now() - 3 * 86_400_000);
    const res = await share({ shareToken: token() });
    expect(res.status).toBe(410);
    expect((await res.json()).code).toBe('SHARE_EXPIRED');
  });

  it('never accepts a client-supplied report: it is ignored, and a body without a token is refused', async () => {
    const forged = { summary: { score: 100 }, findings: [] };
    const noToken = await share({ report: forged, scanId: 'x' });
    expect(noToken.status).toBe(400);
    expect((await noToken.json()).code).toBe('INVALID_SHARE');
    expect(db.calls.shareCreate).toHaveLength(0);

    cacheIt();
    const res = await share({ shareToken: token(), report: forged });
    expect(res.status).toBe(201);
    const { id } = await res.json();
    const looked = await loadSharedReport(id);
    expect(looked.state === 'ok' && looked.report.summary.score).toBe(report().summary.score);
    expect(Object.keys(db.calls.shareCreate[0]).sort()).toEqual([
      'clientCap',
      'globalCap',
      'host',
      'id',
      'ipKey',
      'maxAgeSec',
      'scanId',
      'ttlDays',
      'wideCap',
      'wideKey',
    ]);
  });

  it.each([
    [
      'a token for another key',
      () => mintShareToken(HOST, SID, 'quick', Date.now(), randomBytes(48).toString('base64url')),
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
    const old = token(HOST, SID, Date.now() - (SHARE_TOKEN_TTL_SEC + 60) * 1000);
    const expired = await share({ shareToken: old });
    expect(expired.status).toBe(410);
    expect((await expired.json()).code).toBe('SHARE_EXPIRED');
    db.cache.clear();
    expect((await share({ shareToken: token() })).status).toBe(410);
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
    const viewer = '203.0.113.50:1';
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    for (let i = 0; i < 10; i++) {
      cacheIt(HOST, `scan-cap-${i}-xxxx`);
      expect(
        (await share({ shareToken: token(HOST, `scan-cap-${i}-xxxx`) }, { viewer })).status,
      ).toBe(201);
    }
    cacheIt(HOST, 'scan-cap-over-xxxx');
    const over = await share({ shareToken: token(HOST, 'scan-cap-over-xxxx') }, { viewer });
    expect(over.status).toBe(429);
    expect((await over.json()).code).toBe('SHARE_LIMIT');
    expect(Number(over.headers.get('retry-after'))).toBeGreaterThan(0);
    // a client in another network is fine
    expect(
      (await share({ shareToken: token(HOST, 'scan-cap-over-xxxx') }, { viewer: '198.18.0.5:1' }))
        .status,
    ).toBe(201);
  });

  it('per-network cap: clients in one /24 share a limit, another network is unaffected', async () => {
    vi.stubEnv('SHARE_DAILY_LIMIT_WIDE', '3');
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    const codes: number[] = [];
    for (let i = 1; i <= 4; i++) {
      cacheIt(HOST, `scan-net-${i}-xxxx`);
      codes.push(
        (
          await share(
            { shareToken: token(HOST, `scan-net-${i}-xxxx`) },
            { viewer: `203.0.113.${i}:1` },
          )
        ).status,
      );
    }
    expect(codes).toEqual([201, 201, 201, 429]);
    cacheIt(HOST, 'scan-net-9-xxxx');
    expect(
      (await share({ shareToken: token(HOST, 'scan-net-9-xxxx') }, { viewer: '198.51.100.7:1' }))
        .status,
    ).toBe(201);
  });

  it('per-network cap also holds inside one IPv6 /48', async () => {
    vi.stubEnv('SHARE_DAILY_LIMIT_WIDE', '2');
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    const codes: number[] = [];
    for (let i = 1; i <= 3; i++) {
      cacheIt(HOST, `scan-v6-${i}-xxxxx`);
      codes.push(
        (
          await share(
            { shareToken: token(HOST, `scan-v6-${i}-xxxxx`) },
            { viewer: `2001:db8:1234:${i}::1` },
          )
        ).status,
      );
    }
    expect(codes).toEqual([201, 201, 429]);
  });

  it('global daily cap stops everyone', async () => {
    vi.stubEnv('SHARE_GLOBAL_DAILY_CAP', '2');
    const codes: number[] = [];
    for (let i = 1; i <= 3; i++) {
      const host = `site-${i}.test`;
      cacheIt(host, `scan-gl-${i}-xxxxx`);
      codes.push(
        (
          await share(
            { shareToken: token(host, `scan-gl-${i}-xxxxx`) },
            { viewer: `198.51.${i}.9:1` },
          )
        ).status,
      );
    }
    expect(codes).toEqual([201, 201, 429]);
  });

  it('a bad SHARE_DAILY_LIMIT falls back to the default instead of failing', async () => {
    cacheIt();
    vi.stubEnv('SHARE_DAILY_LIMIT', 'abc');
    expect((await share({ shareToken: token() })).status).toBe(201);
    expect(db.calls.shareCreate[0].clientCap).toBe(10);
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

describe('CSRF: content type and origin', () => {
  it.each([
    ['text/plain', 'text/plain'],
    ['a form post', 'application/x-www-form-urlencoded'],
    ['multipart', 'multipart/form-data; boundary=x'],
    ['no content type', null],
  ])('415 for %s, before anything is read or counted', async (_n, type) => {
    cacheIt();
    const res = await share({ shareToken: token() }, { type });
    expect(res.status).toBe(415);
    expect((await res.json()).code).toBe('UNSUPPORTED_MEDIA_TYPE');
    expect(db.calls.shareCreate).toHaveLength(0);
  });

  it('accepts application/json with a charset', async () => {
    cacheIt();
    expect(
      (await share({ shareToken: token() }, { type: 'application/json; charset=utf-8' })).status,
    ).toBe(201);
  });

  it.each([
    ['a foreign origin', 'https://evil.example'],
    ['the literal null origin', 'null'],
    ['a look-alike of this host', 'http://localhost.evil.example'],
    ['garbage', 'not a url'],
  ])('403 for %s', async (_n, origin) => {
    cacheIt();
    const res = await share({ shareToken: token() }, { origin });
    expect(res.status).toBe(403);
    expect((await res.json()).code).toBe('FORBIDDEN_ORIGIN');
    expect(db.calls.shareCreate).toHaveLength(0);
  });

  it("allows this request's own origin, the canonical site, and no Origin at all", async () => {
    cacheIt();
    vi.stubEnv('SCAN_BURST_MAX', '1000');
    for (const origin of ['http://localhost', SITE_URL, undefined]) {
      expect((await share({ shareToken: token() }, { origin })).status).toBe(201);
    }
  });
});

describe("what a public page shows about someone else's site", () => {
  it('masks secret findings (no location, no preview) and strips query strings', async () => {
    const r = report();
    r.meta.scannedUrl = `https://${HOST}/?session=abc123`;
    r.findings = [
      {
        id: 's1',
        severity: 'critical',
        category: 'secret',
        title: 'Likely API key in client bundle',
        description: 'A key.',
        evidence: 'Redacted preview: sk_l…ab12 (assigned to api key)',
        location: `https://${HOST}/static/app.js`,
        remediation: 'Move it.',
      },
      {
        id: 'r1',
        severity: 'info',
        category: 'tls',
        title: 'HTTP redirects to HTTPS',
        description: 'Upgrades.',
        evidence: `Requested http://${HOST}/?t=tok123; final URL after redirects: https://${HOST}/?t=tok123`,
        location: `http://${HOST}/?t=tok123`,
        remediation: 'None.',
      },
    ];
    db.cache.set(`${HOST}|quick`, { report: r, at: Date.now() });
    const { id } = await (await share({ shareToken: token() })).json();
    const looked = await loadSharedReport(id);
    expect(looked.state).toBe('ok');
    if (looked.state !== 'ok') return;
    const secret = looked.report.findings.find((f) => f.id === 's1')!;
    expect(secret.location).toBeUndefined();
    expect(secret.evidence).toBe(SECRET_HIDDEN_EVIDENCE);
    expect(JSON.stringify(looked.report)).not.toMatch(/sk_l…ab12|app\.js|abc123|tok123/);
    expect(looked.report.meta.scannedUrl).toBe(`https://${HOST}/`);
  });

  it('masks again at render time even if a stored row was not masked', async () => {
    const r = report();
    r.findings = [
      {
        id: 's1',
        severity: 'critical',
        category: 'secret',
        title: 'Key',
        description: 'd',
        evidence: 'Redacted preview: abcd…wxyz',
        location: 'https://x.test/a.js?k=1',
        remediation: 'r',
      },
    ];
    db.shared.set('M'.repeat(22), {
      host: HOST,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1e9).toISOString(),
      report: r,
    });
    const looked = await loadSharedReport('M'.repeat(22));
    expect(JSON.stringify(looked)).not.toMatch(/abcd…wxyz|a\.js/);
  });

  it('a host on the scanner denylist is a 404 even if a share exists', async () => {
    cacheIt();
    const { id } = await (await share({ shareToken: token() })).json();
    expect((await loadSharedReport(id)).state).toBe('ok');
    vi.stubEnv('SCANNER_DENYLIST', 'shared-site.test');
    expect((await loadSharedReport(id)).state).toBe('missing');
  });
});

describe('shared report lookup', () => {
  it('unknown, malformed and expired ids are "missing"', async () => {
    cacheIt();
    const { id } = await (await share({ shareToken: token() })).json();
    expect((await loadSharedReport(id)).state).toBe('ok');
    expect((await loadSharedReport('A'.repeat(22))).state).toBe('missing');
    expect((await loadSharedReport('../../etc/passwd')).state).toBe('missing');
    expect(db.calls.shareGet).not.toContain('../../etc/passwd');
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

describe('POST /api/maintenance/share-delete', () => {
  const MAINT = process.env.MAINTENANCE_TOKEN as string;
  const del = (body: unknown, auth: string | null = `Bearer ${MAINT}`) =>
    shareDelete(
      new Request('http://localhost/api/maintenance/share-delete', {
        method: 'POST',
        headers: auth ? { authorization: auth, 'content-type': 'application/json' } : {},
        body: typeof body === 'string' ? body : JSON.stringify(body),
      }),
    );

  it('removes a share with the maintenance token, and the page then 404s', async () => {
    cacheIt();
    const { id } = await (await share({ shareToken: token() })).json();
    const res = await del({ id });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ success: true, deleted: true });
    expect((await loadSharedReport(id)).state).toBe('missing');
    expect(await (await del({ id })).json()).toEqual({ success: true, deleted: false });
  });

  it.each([
    ['no header', null],
    ['a wrong token', 'Bearer wrong-token-wrong-token-wrong-token-1234'],
    ['a different scheme', `Basic ${MAINT}`],
  ])('401 with %s, and nothing is deleted', async (_n, auth) => {
    cacheIt();
    const { id } = await (await share({ shareToken: token() })).json();
    expect((await del({ id }, auth)).status).toBe(401);
    expect(db.calls.shareDelete).toHaveLength(0);
    expect(db.shared.has(id)).toBe(true);
  });

  it('401 for everyone when no token is configured; 400 for a bad id; 503 when the database is down; GET 405', async () => {
    vi.stubEnv('MAINTENANCE_TOKEN', '');
    expect((await del({ id: 'A'.repeat(22) }, 'Bearer ' + 'a'.repeat(40))).status).toBe(401);
    vi.unstubAllEnvs();
    vi.stubEnv('SHARE_HMAC_KEY', SHARE_KEY);
    expect((await del({ id: 'no' })).status).toBe(400);
    expect((await del('not json')).status).toBe(400);
    db.failWith = unavailable();
    expect((await del({ id: 'A'.repeat(22) })).status).toBe(503);
    expect(shareDeleteGet().status).toBe(405);
  });
});
