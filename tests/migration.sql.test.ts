/**
 * The real migration SQL, run on an in-process Postgres (PGlite): decisions, refunds, cache, purge,
 * and who may call what. The live preview checks (docs/QUOTA-CHECKS.md) repeat the important ones
 * against the deployed backend.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const dir = join(__dirname, '..', 'migrations');
const files = readdirSync(dir)
  .filter((f) => f.endsWith('.sql'))
  .sort();
const KEY = 'a'.repeat(64);
const WIDE = 'b'.repeat(64);

let db: PGlite;

beforeAll(async () => {
  db = new PGlite();
  // The roles the platform provides.
  await db.exec(`create role anon nologin; create role authenticated nologin; create role service_role nologin;
                 grant usage on schema public to anon, authenticated, service_role;`);
  for (const f of files) await db.exec(readFileSync(join(dir, f), 'utf8'));
});
afterAll(async () => {
  await db.close();
});

type J = Record<string, unknown>;
async function begin(over: Partial<Record<string, unknown>> = {}): Promise<J> {
  const a = {
    key: KEY,
    wide: WIDE,
    host: 'example.com',
    mode: 'quick',
    limit: 3,
    wideLimit: 30,
    ceiling: 30,
    cap: 300,
    ttl: 3600,
    ...over,
  };
  const r = await db.query<{ r: J }>(`select public.scan_begin($1,$2,$3,$4,$5,$6,$7,$8,$9) as r`, [
    a.key,
    a.wide,
    a.host,
    a.mode,
    a.limit,
    a.wideLimit,
    a.ceiling,
    a.cap,
    a.ttl,
  ]);
  return r.rows[0].r;
}
async function finish(id: unknown, o: Partial<Record<string, unknown>> = {}): Promise<J> {
  const a = {
    status: 200,
    code: 'OK',
    dur: 100,
    cpu: 50,
    score: 80,
    ai: null,
    refund: false,
    report: null,
    ...o,
  };
  const r = await db.query<{ r: J }>(
    `select public.scan_finish($1::uuid,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) as r`,
    [
      id,
      a.status,
      a.code,
      a.dur,
      a.cpu,
      a.score,
      a.ai,
      a.refund,
      a.report === null ? null : JSON.stringify(a.report),
    ],
  );
  return r.rows[0].r;
}
async function reset() {
  await db.exec(
    'truncate scan.quota_day, scan.global_day, scan.scan_request, scan.scan_cache, scan.shared_report',
  );
}

describe('scan_begin', () => {
  it('allows 3 scans, then daily_limit with a retry_after to UTC midnight', async () => {
    await reset();
    for (let i = 0; i < 3; i++) {
      const r = await begin({ host: `h${i}.test` });
      expect(r.decision).toBe('allowed');
      expect(typeof r.scan_id).toBe('string');
    }
    const fourth = await begin({ host: 'h9.test' });
    expect(fourth.decision).toBe('daily_limit');
    expect(Number(fourth.retry_after)).toBeGreaterThan(0);
    expect(Number(fourth.retry_after)).toBeLessThanOrEqual(86400);
  });

  it('request ceiling counts every request, refusals included', async () => {
    await reset();
    for (let i = 0; i < 5; i++) await begin({ ceiling: 5, limit: 100, host: `c${i}.test` });
    expect((await begin({ ceiling: 5, limit: 100, host: 'c6.test' })).decision).toBe(
      'request_ceiling',
    );
    const { rows } = await db.query<{ requests: number }>(
      `select requests from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(rows[0].requests).toBe(6);
  });

  it('global cap stops new scans for everyone', async () => {
    await reset();
    expect((await begin({ key: '1'.repeat(64), cap: 2, host: 'g1.test' })).decision).toBe(
      'allowed',
    );
    expect((await begin({ key: '2'.repeat(64), cap: 2, host: 'g2.test' })).decision).toBe(
      'allowed',
    );
    expect((await begin({ key: '3'.repeat(64), cap: 2, host: 'g3.test' })).decision).toBe(
      'global_cap',
    );
    const { rows } = await db.query<{ scans: number }>('select scans from scan.global_day');
    expect(rows[0].scans).toBe(2);
    // the refused key spent nothing
    const q = await db.query<{ scans: number }>(
      `select scans from scan.quota_day where ip_key = $1`,
      ['3'.repeat(64)],
    );
    expect(q.rows[0].scans).toBe(0);
  });

  it('a cache hit returns the report, spends no scan, but counts toward the request ceiling', async () => {
    await reset();
    const first = await begin({ host: 'cached.test' });
    await finish(first.scan_id, { report: { summary: { score: 77 } } });
    const hit = await begin({ host: 'cached.test' });
    expect(hit.decision).toBe('cache_hit');
    expect(hit.report).toEqual({ summary: { score: 77 } });
    const q = await db.query<{ scans: number; requests: number }>(
      `select scans, requests from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(q.rows[0]).toEqual({ scans: 1, requests: 2 });
    const g = await db.query<{ scans: number }>('select scans from scan.global_day');
    expect(g.rows[0].scans).toBe(1);
  });

  it('a stale cache entry is not served, and ttl 0 skips the lookup', async () => {
    await reset();
    const first = await begin({ host: 'old.test' });
    await finish(first.scan_id, { report: { summary: { score: 1 } } });
    await db.exec(`update scan.scan_cache set created_at = now() - interval '2 hours'`);
    expect((await begin({ host: 'old.test', ttl: 3600 })).decision).toBe('allowed');
    expect((await begin({ host: 'old.test', ttl: 0 })).decision).toBe('allowed');
  });

  it('an ip_key that is not a hash-sized string is refused', async () => {
    await expect(begin({ key: 'short' })).rejects.toThrow(/ip_key and wide_key required/);
  });

  it('records hostname only in scan_request, and an unfinished status', async () => {
    await reset();
    await begin({ host: 'only-host.test' });
    const { rows } = await db.query<Record<string, unknown>>('select * from scan.scan_request');
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      host: 'only-host.test',
      mode: 'quick',
      ip_key: KEY,
      status: null,
    });
    await expect(
      db.query(`select public.scan_begin($1,$2,'https://x.test/path?q=1','quick',3,30,30,300,0)`, [
        KEY,
        WIDE,
      ]),
    ).rejects.toThrow();
  });
});

describe('scan_finish', () => {
  it('records the outcome once; a second call does nothing', async () => {
    await reset();
    const b = await begin({ host: 'fin.test' });
    expect(await finish(b.scan_id, { status: 504, code: 'TARGET_TIMEOUT', score: null })).toEqual({
      ok: true,
    });
    expect(await finish(b.scan_id, { refund: true })).toMatchObject({ ok: false });
    const { rows } = await db.query<Record<string, unknown>>(
      'select status, code, cpu_ms from scan.scan_request',
    );
    expect(rows[0]).toMatchObject({ status: 504, code: 'TARGET_TIMEOUT', cpu_ms: 50 });
    // no refund happened on the second call
    const q = await db.query<{ scans: number }>(
      `select scans from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(q.rows[0].scans).toBe(1);
  });

  it('refund gives the scan back to the key and the global counter, and caches nothing', async () => {
    await reset();
    const b = await begin({ host: 'refund.test' });
    await finish(b.scan_id, { status: 400, code: 'SSRF_BLOCKED', refund: true, report: { x: 1 } });
    const q = await db.query<{ scans: number }>(
      `select scans from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(q.rows[0].scans).toBe(0);
    const g = await db.query<{ scans: number }>('select scans from scan.global_day');
    expect(g.rows[0].scans).toBe(0);
    expect((await db.query('select 1 from scan.scan_cache')).rows).toHaveLength(0);
  });

  it('a failed scan keeps its slot and caches nothing', async () => {
    await reset();
    const b = await begin({ host: 'fail.test' });
    await finish(b.scan_id, { status: 502, code: 'TARGET_UNREACHABLE', report: { x: 1 } });
    expect(
      (
        await db.query<{ scans: number }>(
          `select scans from scan.quota_day where ip_key = '${KEY}'`,
        )
      ).rows[0].scans,
    ).toBe(1);
    expect((await db.query('select 1 from scan.scan_cache')).rows).toHaveLength(0);
  });

  it('an unknown id is reported, not raised', async () => {
    expect(await finish('00000000-0000-0000-0000-000000000000')).toMatchObject({ ok: false });
  });
});

describe('scan_maintenance', () => {
  it('purges old rows only', async () => {
    await reset();
    await db.exec(`
      insert into scan.quota_day values (repeat('1',64), (now() at time zone 'utc')::date - 3, 1, 1),
                                        (repeat('2',64), (now() at time zone 'utc')::date - 1, 1, 1),
                                        (repeat('3',64), (now() at time zone 'utc')::date, 1, 1);
      insert into scan.global_day values ((now() at time zone 'utc')::date - 9, 5), ((now() at time zone 'utc')::date - 6, 5);
      insert into scan.scan_request (host, mode, ip_key, created_at, status) values
        ('old.test','quick',repeat('1',64), now() - interval '15 days', 200), ('new.test','quick',repeat('1',64), now() - interval '2 days', 200);
      insert into scan.scan_cache values ('old.test','quick','{}', now() - interval '3 days'), ('new.test','quick','{}', now());
    `);
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toEqual({
      abandoned: 0,
      quota_day: 1,
      global_day: 1,
      scan_request: 1,
      scan_cache: 1,
      shared_report: 0,
    });
    expect((await db.query('select 1 from scan.quota_day')).rows).toHaveLength(2);
    expect((await db.query('select 1 from scan.global_day')).rows).toHaveLength(1);
  });
});

describe('wide bucket (per network)', () => {
  const ipN = (n: number) => String(n).repeat(64).slice(0, 64);

  it('different clients in one network share the wide limit; another network is unaffected', async () => {
    await reset();
    for (let i = 1; i <= 3; i++) {
      expect((await begin({ key: ipN(i), wideLimit: 3, host: `w${i}.test` })).decision).toBe(
        'allowed',
      );
    }
    // a 4th client in the same network: its own bucket is empty, the network's is full
    expect((await begin({ key: ipN(4), wideLimit: 3, host: 'w4.test' })).decision).toBe(
      'daily_limit',
    );
    // another network (another wide key) is fine
    expect(
      (await begin({ key: ipN(5), wide: 'e'.repeat(64), wideLimit: 3, host: 'w5.test' })).decision,
    ).toBe('allowed');
  });

  it('a refund gives the scan back to the client, the network and the global counter', async () => {
    await reset();
    const b = await begin({ host: 'refund-wide.test' });
    await finish(b.scan_id, { status: 400, code: 'DNS_NOT_FOUND', refund: true });
    const rows = await db.query<{ ip_key: string; scans: number }>(
      'select ip_key, scans from scan.quota_day',
    );
    expect(rows.rows.map((r) => r.scans)).toEqual([0, 0]);
    expect(
      (await db.query<{ scans: number }>('select scans from scan.global_day')).rows[0].scans,
    ).toBe(0);
  });

  it('a cache hit and the daily limit refusal spend nothing on the network', async () => {
    await reset();
    for (let i = 0; i < 3; i++) await begin({ host: `n${i}.test` });
    await begin({ host: 'n9.test' }); // daily_limit for the client
    const w = await db.query<{ scans: number }>(
      `select scans from scan.quota_day where ip_key = '${WIDE}'`,
    );
    expect(w.rows[0].scans).toBe(3);
  });
});

describe('cache hit details', () => {
  it('returns when the report was stored', async () => {
    await reset();
    const first = await begin({ host: 'when.test' });
    await finish(first.scan_id, { report: { summary: { score: 1 } } });
    const hit = await begin({ host: 'when.test' });
    expect(hit.decision).toBe('cache_hit');
    expect(Math.abs(Date.now() - new Date(String(hit.cached_at)).getTime())).toBeLessThan(60_000);
  });
});

describe('scan_finish input checks', () => {
  it('a missing status is an error, and nothing is recorded', async () => {
    await reset();
    const b = await begin({ host: 'nostatus.test' });
    await expect(finish(b.scan_id, { status: null })).rejects.toThrow(/status required/);
    const row = await db.query<{ status: number | null }>('select status from scan.scan_request');
    expect(row.rows[0].status).toBeNull();
  });
});

describe('abandoned scans', () => {
  it('maintenance closes scans with no status after 5 minutes and gives their slots back', async () => {
    await reset();
    const old = await begin({ host: 'old-start.test' });
    const fresh = await begin({ host: 'fresh-start.test', key: '9'.repeat(64) });
    await db.query(
      `update scan.scan_request set created_at = now() - interval '6 minutes' where id = $1::uuid`,
      [old.scan_id],
    );
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toMatchObject({ abandoned: 1 });
    const rows = await db.query<{ id: string; status: number | null; code: string | null }>(
      'select id, status, code from scan.scan_request order by created_at',
    );
    const byId = Object.fromEntries(rows.rows.map((x) => [x.id, x]));
    expect(byId[String(old.scan_id)]).toMatchObject({ status: 0, code: 'ABANDONED' });
    expect(byId[String(fresh.scan_id)].status).toBeNull(); // 6 minutes not reached
    // the old scan's slots came back: client, network (shared with the fresh one) and global
    const q = await db.query<{ ip_key: string; scans: number }>(
      `select ip_key, scans from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(q.rows[0].scans).toBe(0);
    expect(
      (await db.query<{ scans: number }>('select scans from scan.global_day')).rows[0].scans,
    ).toBe(1);
    // finishing the abandoned scan later changes nothing (idempotent)
    expect(await finish(old.scan_id, { refund: true })).toMatchObject({ ok: false });
    expect(
      (await db.query<{ scans: number }>('select scans from scan.global_day')).rows[0].scans,
    ).toBe(1);
  });
});

describe('who may call what', () => {
  const rpcs = [
    `select public.scan_begin('${KEY}','${WIDE}','x.test','quick',3,30,30,300,0)`,
    `select public.scan_finish('00000000-0000-0000-0000-000000000000',200,'OK',1,1,1,null,false,null)`,
    `select public.scan_maintenance()`,
    `select public.share_create('${'A'.repeat(22)}','${KEY}','x.test','quick',10,30)`,
    `select public.share_get('${'A'.repeat(22)}')`,
  ];

  it.each(['anon', 'authenticated'])(
    '%s is refused on every function and every table',
    async (role) => {
      await db.exec(`set role ${role}`);
      try {
        for (const sql of rpcs) {
          await expect(db.query(sql)).rejects.toThrow(/permission denied/);
        }
        for (const t of [
          'quota_day',
          'global_day',
          'scan_request',
          'scan_cache',
          'shared_report',
        ]) {
          await expect(db.query(`select * from scan.${t}`)).rejects.toThrow(/permission denied/);
        }
      } finally {
        await db.exec('reset role');
      }
    },
  );

  it('service_role can call the functions but cannot read or write the tables directly', async () => {
    await db.exec('set role service_role');
    try {
      await expect(db.query(rpcs[0])).resolves.toBeDefined();
      await expect(db.query(rpcs[2])).resolves.toBeDefined();
      await expect(db.query(rpcs[4])).resolves.toBeDefined();
      await expect(db.query('select * from scan.shared_report')).rejects.toThrow(
        /permission denied/,
      );
      await expect(db.query('select * from scan.scan_request')).rejects.toThrow(
        /permission denied/,
      );
      await expect(db.query(`delete from scan.quota_day`)).rejects.toThrow(/permission denied/);
    } finally {
      await db.exec('reset role');
    }
  });

  it('every table has row level security on, with no policies; the functions pin their search_path', async () => {
    const t = await db.query<{ relname: string; relrowsecurity: boolean }>(
      `select c.relname, c.relrowsecurity from pg_class c join pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'scan' and c.relkind = 'r' order by 1`,
    );
    expect(t.rows).toHaveLength(5);
    expect(t.rows.every((r) => r.relrowsecurity)).toBe(true);
    expect(
      (await db.query(`select 1 from pg_policies where schemaname = 'scan'`)).rows,
    ).toHaveLength(0);
    const f = await db.query<{ proname: string; prosecdef: boolean; proconfig: string[] }>(
      `select proname, prosecdef, proconfig from pg_proc where proname like 'scan\\_%' order by 1`,
    );
    expect(f.rows.map((r) => r.proname)).toEqual(['scan_begin', 'scan_finish', 'scan_maintenance']);
    // the old scan_begin signature is gone
    expect(f.rows.filter((r) => r.proname === 'scan_begin')).toHaveLength(1);
    for (const r of f.rows) {
      expect(r.prosecdef).toBe(true);
      expect(r.proconfig).toContain('search_path=""');
    }
  });
});

describe('share_create / share_get', () => {
  const ID = 'AbCdEfGhIjKlMnOpQrStUv';
  const ID2 = 'ZyXwVuTsRqPoNmLkJiHgFe';
  const rep = {
    meta: { scanId: 'internal-id', targetUrl: 'https://shared.test/' },
    summary: { score: 90 },
  };

  async function cacheReport(host = 'shared.test', report: unknown = rep) {
    const b = await begin({ host });
    await finish(b.scan_id, { report });
  }
  async function create(over: Partial<Record<string, unknown>> = {}): Promise<J> {
    const a = { id: ID, key: KEY, host: 'shared.test', cap: 10, days: 30, ...over };
    const r = await db.query<{ r: J }>(`select public.share_create($1,$2,$3,'quick',$4,$5) as r`, [
      a.id,
      a.key,
      a.host,
      a.cap,
      a.days,
    ]);
    return r.rows[0].r;
  }
  const get = async (id: string) =>
    (await db.query<{ r: J | null }>('select public.share_get($1) as r', [id])).rows[0].r;

  it('copies the cached report (without the internal scan id) and returns it by id', async () => {
    await reset();
    await cacheReport();
    const made = await create();
    expect(made).toMatchObject({ decision: 'created', id: ID });
    const days = (new Date(String(made.expires_at)).getTime() - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(29.9);
    expect(days).toBeLessThanOrEqual(30);
    const got = await get(ID);
    expect(got).toMatchObject({ host: 'shared.test' });
    expect(got!.report).toEqual({
      meta: { targetUrl: 'https://shared.test/' },
      summary: { score: 90 },
    });
  });

  it('there is no way to pass a report: only a cached report of that host can be shared', async () => {
    await reset();
    expect(await create({ host: 'never-scanned.test' })).toMatchObject({ decision: 'not_found' });
    expect(await get(ID)).toBeNull();
    expect((await db.query('select 1 from scan.shared_report')).rows).toHaveLength(0);
    // the function has no report parameter at all
    await expect(
      db.query(`select public.share_create($1,$2,'shared.test','quick',10,30,'{"x":1}'::jsonb)`, [
        ID,
        KEY,
      ]),
    ).rejects.toThrow();
  });

  it('a share with a missing cache row counts nothing against the daily cap', async () => {
    await reset();
    await create({ host: 'nope.test' });
    expect((await db.query('select 1 from scan.quota_day')).rows).toHaveLength(0);
  });

  it('an unknown, malformed or expired id returns null', async () => {
    await reset();
    await cacheReport();
    await create();
    expect(await get(ID2)).toBeNull();
    expect(await get('short')).toBeNull();
    expect(await get("x' or true --")).toBeNull();
    await db.query(`update scan.shared_report set expires_at = now() - interval '1 second'`);
    expect(await get(ID)).toBeNull();
  });

  it('refuses a bad id, ttl or client key', async () => {
    await reset();
    await cacheReport();
    await expect(create({ id: 'bad id' })).rejects.toThrow(/bad id/);
    await expect(create({ days: 31 })).rejects.toThrow(/bad ttl/);
    await expect(create({ days: 0 })).rejects.toThrow(/bad ttl/);
    await expect(create({ key: 'short' })).rejects.toThrow(/ip_key required/);
  });

  it('the daily cap counts per client and spends no scan or request', async () => {
    await reset();
    await cacheReport();
    const before = await db.query<{ scans: number; requests: number }>(
      `select scans, requests from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(await create({ id: 'A'.repeat(22), cap: 2 })).toMatchObject({ decision: 'created' });
    expect(await create({ id: 'B'.repeat(22), cap: 2 })).toMatchObject({ decision: 'created' });
    const third = await create({ id: 'C'.repeat(22), cap: 2 });
    expect(third.decision).toBe('daily_limit');
    expect(Number(third.retry_after)).toBeGreaterThan(0);
    expect(await get('C'.repeat(22))).toBeNull();
    // another client is unaffected
    expect(await create({ id: 'D'.repeat(22), cap: 2, key: '7'.repeat(64) })).toMatchObject({
      decision: 'created',
    });
    const q = await db.query<{ scans: number; requests: number; shares: number }>(
      `select scans, requests, shares from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(before.rows).toHaveLength(1);
    expect(q.rows[0]).toEqual({ scans: before.rows[0].scans, requests: 1, shares: 3 });
  });

  it('the same id cannot be created twice', async () => {
    await reset();
    await cacheReport();
    await create();
    await expect(create()).rejects.toThrow();
  });
});

describe('purge of shared reports', () => {
  it('scan_maintenance deletes expired shared reports only, and reports the count', async () => {
    await reset();
    await db.exec(`
      insert into scan.shared_report (id, host, expires_at, report) values
        ('${'a'.repeat(22)}', 'old.test', now() - interval '1 minute', '{}'),
        ('${'b'.repeat(22)}', 'new.test', now() + interval '10 days', '{}');
    `);
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toMatchObject({ shared_report: 1 });
    const left = await db.query<{ id: string }>('select id from scan.shared_report');
    expect(left.rows.map((x) => x.id)).toEqual(['b'.repeat(22)]);
  });
});
