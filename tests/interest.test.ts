import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { POST } from '../app/api/interest/route';
import { GET } from '../app/api/maintenance/interest/route';
import { setScanDbForTests } from '../lib/server/db';
import { resetBurst } from '../lib/server/burst';
import { FakeScanDb, unavailable } from './helpers/fakeScanDb';

const TOKEN = process.env.MAINTENANCE_TOKEN as string;
let db: FakeScanDb;
let n = 0;

function post(body: string | undefined, headers: Record<string, string> = {}, viewer?: string) {
  n += 1;
  return POST(
    new Request('http://localhost/api/interest', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'cloudfront-viewer-address': viewer ?? `203.0.${n % 250}.1:5000`,
        ...headers,
      },
      body,
    }),
  );
}

beforeEach(() => {
  db = new FakeScanDb();
  setScanDbForTests(db);
  resetBurst();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  setScanDbForTests(undefined);
});

describe('POST /api/interest', () => {
  it.each([[undefined], ['{}'], ['{"choice":"team"}'], ['{"choice":"no"}']])(
    '204 for %j',
    async (body) => {
      const res = await post(body);
      expect(res.status).toBe(204);
      expect(await res.text()).toBe('');
      expect(db.interestTotal).toBe(1);
    },
  );

  it('counts "team" (and an empty body) as yes and "no" as no, in the same aggregate', async () => {
    await post('{}');
    await post('{"choice":"team"}');
    await post('{"choice":"no"}');
    expect(db.interestCalls.map((c) => c.choice)).toEqual(['team', 'team', 'no']);
    expect([db.interestYes, db.interestNo]).toEqual([2, 1]);
  });

  it('refuses a foreign origin with 403 and a non-JSON type with 415, counting nothing', async () => {
    expect((await post('{}', { origin: 'https://evil.example' })).status).toBe(403);
    expect((await post('{}', { 'content-type': 'text/plain' })).status).toBe(415);
    expect(db.interestTotal).toBe(0);
  });

  it('a same-origin Origin is accepted', async () => {
    expect((await post('{}', { origin: 'http://localhost' })).status).toBe(204);
  });

  it.each(['{"choice":"maybe"}', '{"choice":"team","email":"a@b.test"}', '[]', 'nope', '"team"'])(
    '400 for the body %j and nothing is counted',
    async (body) => {
      expect((await post(body)).status).toBe(400);
      expect(db.interestTotal).toBe(0);
    },
  );

  it('413 for a large body', async () => {
    expect((await post(JSON.stringify({ choice: 'team', pad: 'x'.repeat(1000) }))).status).toBe(
      413,
    );
  });

  it('counts one click per client per day; a repeat is still 204 but not counted', async () => {
    const viewer = '198.51.100.9:1234';
    expect((await post('{}', {}, viewer)).status).toBe(204);
    expect((await post('{}', {}, viewer)).status).toBe(204);
    expect((await post('{}', {}, '198.51.100.10:1')).status).toBe(204);
    expect(db.interestTotal).toBe(2);
  });

  it('a whole IPv6 /48 (rotating /64s) counts at most 2 answers a day', async () => {
    const v = (n: number) => `[2001:db8:abcd:${n}::1]:5000`;
    for (let i = 1; i <= 5; i++) expect((await post('{}', {}, v(i))).status).toBe(204);
    expect(db.interestTotal).toBe(2);
    // another /48 is counted
    expect((await post('{}', {}, '[2001:db8:ffff:1::1]:5000')).status).toBe(204);
    expect(db.interestTotal).toBe(3);
  });

  it('sends the HMAC client and network keys and the 5000 daily cap, never the address', async () => {
    await post('{}', {}, '198.51.100.9:1234');
    const call = db.interestCalls[0];
    expect(call.dailyCap).toBe(5000);
    expect(call.ipKey).toMatch(/^[0-9a-f]{64}$/);
    expect(call.wideKey).toMatch(/^[0-9a-f]{64}$/);
    expect(call.wideKey).not.toBe(call.ipKey);
    expect(JSON.stringify(call)).not.toContain('198.51.100');
  });

  it('stops counting at the global daily cap and still answers 204', async () => {
    db.interestTotal = 5000;
    expect((await post('{}')).status).toBe(204);
    expect(db.interestTotal).toBe(5000);
  });

  it('204 without counting when no client address can be resolved', async () => {
    const res = await POST(
      new Request('http://localhost/api/interest', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    );
    expect(res.status).toBe(204);
    expect(db.interestCalls).toHaveLength(0);
  });

  it('503 when the database is unavailable', async () => {
    db.failWith = unavailable();
    expect((await post('{}')).status).toBe(503);
  });

  it('is rate limited per client in bursts', async () => {
    const viewer = '198.51.100.77:1';
    const codes: number[] = [];
    for (let i = 0; i < 8; i++) codes.push((await post('{}', {}, viewer)).status);
    expect(codes).toContain(429);
  });
});

describe('GET /api/maintenance/interest', () => {
  const call = (headers: Record<string, string> = {}) =>
    GET(new Request('http://localhost/api/maintenance/interest', { headers }));

  it.each([
    ['no header', {}],
    ['a wrong token', { authorization: 'Bearer wrong-token-wrong-token-wrong-token-1234' }],
    ['a prefix', { authorization: 'Bearer x' }],
    ['a different scheme', { authorization: `Basic ${TOKEN}` }],
  ])('401 for %s', async (_n, headers) => {
    const res = await call(headers);
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toBe('Bearer');
    expect(db.interestDaysAsked).toBe(0);
  });

  it('401 when no token is configured', async () => {
    vi.stubEnv('MAINTENANCE_TOKEN', '');
    expect((await call({ authorization: `Bearer ${TOKEN}` })).status).toBe(401);
    vi.unstubAllEnvs();
  });

  it('returns the daily counts of the last 60 days, never cached', async () => {
    await post('{}');
    const res = await call({ authorization: `Bearer ${TOKEN}` });
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = await res.json();
    expect(body).toMatchObject({ success: true, days: [{ yes: 1, no: 0 }] });
    expect(Object.keys(body.days[0]).sort()).toEqual(['day', 'no', 'yes']);
    expect(db.interestDaysAsked).toBe(60);
  });

  it('503 when the database is unavailable', async () => {
    db.failWith = unavailable();
    expect((await call({ authorization: `Bearer ${TOKEN}` })).status).toBe(503);
  });
});
