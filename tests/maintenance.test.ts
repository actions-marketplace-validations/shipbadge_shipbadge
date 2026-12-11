import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { POST, GET, tokensMatch } from '../app/api/maintenance/route';
import { setScanDbForTests } from '../lib/server/db';
import { FakeScanDb, unavailable } from './helpers/fakeScanDb';

// The route also scans the example sites; these tests are about the purge and the token, so no scan runs.
vi.mock('../lib/server/prewarm', () => ({ prewarmExamples: vi.fn().mockResolvedValue([]) }));

const TOKEN = process.env.MAINTENANCE_TOKEN as string;
let db: FakeScanDb;

const call = (headers: Record<string, string> = {}) =>
  POST(new Request('http://localhost/api/maintenance', { method: 'POST', headers }));

beforeEach(() => {
  db = new FakeScanDb();
  setScanDbForTests(db);
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  setScanDbForTests(undefined);
});

describe('POST /api/maintenance', () => {
  it('purges and returns counts with the right bearer token, never cached', async () => {
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(await res.json()).toEqual({
      success: true,
      purged: {
        abandoned: 0,
        quota_day: 0,
        global_day: 0,
        scan_request: 0,
        scan_cache: 0,
        shared_report: 0,
      },
      prewarmed: [],
    });
    expect(db.calls.maintenance).toBe(1);
  });

  it('frees abandoned scans one call at a time, then purges; the count is reported', async () => {
    db.abandoned = 3;
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect(res.status).toBe(200);
    expect((await res.json()).purged.abandoned).toBe(3);
    expect(db.calls.releaseAbandoned).toBe(4); // three freed, the fourth finds none
    expect(db.calls.maintenance).toBe(1);
  });

  it('caps the loop at 500 releases and still purges', async () => {
    db.abandoned = 10_000;
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect((await res.json()).purged.abandoned).toBe(500);
    expect(db.calls.releaseAbandoned).toBe(500);
    expect(db.calls.maintenance).toBe(1);
  });

  it('stops releasing after the time budget (about 20 s) and still purges', async () => {
    let now = 1_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    db.abandoned = 10_000;
    const real = db.releaseAbandoned.bind(db);
    db.releaseAbandoned = async () => {
      now += 6_000; // each call "takes" 6 s
      return real();
    };
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect(res.status).toBe(200);
    expect(db.calls.releaseAbandoned).toBe(4); // 6, 12, 18, 24 s: the loop stops once 20 s are used
    expect((await res.json()).purged.abandoned).toBe(4);
    expect(db.calls.maintenance).toBe(1);
  });

  it('a failing release does not stop the purge', async () => {
    db.releaseAbandoned = async () => {
      throw new Error('blip');
    };
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect(res.status).toBe(200);
    expect(db.calls.maintenance).toBe(1);
  });

  it.each([
    ['no header', {}],
    ['wrong token', { authorization: 'Bearer wrong-token-wrong-token-wrong-token-1234' }],
    ['a prefix of the token', { authorization: `Bearer ${'x'}` }],
    ['the token with a suffix', { authorization: `Bearer ${TOKEN}x` }],
    ['not a bearer scheme', { authorization: `Basic ${TOKEN}` }],
    ['the token in a query-style header', { 'x-maintenance-token': TOKEN }],
    ['an empty bearer', { authorization: 'Bearer ' }],
  ])('401 for %s, and the database is never touched', async (_n, headers) => {
    const res = await call(headers);
    expect(res.status).toBe(401);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(db.calls.maintenance).toBe(0);
  });

  it('401 for everyone when no token is configured', async () => {
    vi.stubEnv('MAINTENANCE_TOKEN', '');
    expect((await call({ authorization: 'Bearer ' + 'a'.repeat(40) })).status).toBe(401);
    expect(db.calls.maintenance).toBe(0);
  });

  it('503 (not 500, no detail) when the database is down', async () => {
    db.failWith = unavailable();
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect(res.status).toBe(503);
    expect(JSON.stringify(await res.json())).not.toMatch(/timed out/);
  });

  it('GET is 405', async () => {
    expect(GET().status).toBe(405);
  });
});

describe('tokensMatch', () => {
  it('compares in constant time over equal-length digests, so lengths do not matter', () => {
    expect(tokensMatch('abc', 'abc')).toBe(true);
    expect(tokensMatch('abc', 'abcd')).toBe(false);
    expect(tokensMatch('', 'abc')).toBe(false);
    expect(tokensMatch('x'.repeat(10_000), 'abc')).toBe(false);
  });
});
