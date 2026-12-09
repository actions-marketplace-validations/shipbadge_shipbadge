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
const file = readdirSync(dir).filter((f) => f.endsWith('_deploylens_init.sql'))[0];
const KEY = 'a'.repeat(64);

let db: PGlite;

beforeAll(async () => {
  db = new PGlite();
  // The roles the platform provides.
  await db.exec(`create role anon nologin; create role authenticated nologin; create role service_role nologin;
                 grant usage on schema public to anon, authenticated, service_role;`);
  await db.exec(readFileSync(join(dir, file), 'utf8'));
});
afterAll(async () => {
  await db.close();
});

type J = Record<string, unknown>;
async function begin(over: Partial<Record<string, unknown>> = {}): Promise<J> {
  const a = {
    key: KEY,
    host: 'example.com',
    mode: 'quick',
    limit: 3,
    ceiling: 30,
    cap: 300,
    ttl: 3600,
    ...over,
  };
  const r = await db.query<{ r: J }>(`select public.scan_begin($1,$2,$3,$4,$5,$6,$7) as r`, [
    a.key,
    a.host,
    a.mode,
    a.limit,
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
  await db.exec('truncate scan.quota_day, scan.global_day, scan.scan_request, scan.scan_cache');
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
    const { rows } = await db.query<{ requests: number }>('select requests from scan.quota_day');
    expect(rows[0].requests).toBe(6);
  });

  it('global cap stops new scans for everyone', async () => {
    await reset();
    expect((await begin({ key: 'b'.repeat(64), cap: 2, host: 'g1.test' })).decision).toBe(
      'allowed',
    );
    expect((await begin({ key: 'c'.repeat(64), cap: 2, host: 'g2.test' })).decision).toBe(
      'allowed',
    );
    expect((await begin({ key: 'd'.repeat(64), cap: 2, host: 'g3.test' })).decision).toBe(
      'global_cap',
    );
    const { rows } = await db.query<{ scans: number }>('select scans from scan.global_day');
    expect(rows[0].scans).toBe(2);
    // the refused key spent nothing
    const q = await db.query<{ scans: number }>(
      `select scans from scan.quota_day where ip_key = $1`,
      ['d'.repeat(64)],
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
      'select scans, requests from scan.quota_day',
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
    await expect(begin({ key: 'short' })).rejects.toThrow(/ip_key required/);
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
      db.query(`select public.scan_begin($1,'https://x.test/path?q=1','quick',3,30,300,0)`, [KEY]),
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
    const q = await db.query<{ scans: number }>('select scans from scan.quota_day');
    expect(q.rows[0].scans).toBe(1);
  });

  it('refund gives the scan back to the key and the global counter, and caches nothing', async () => {
    await reset();
    const b = await begin({ host: 'refund.test' });
    await finish(b.scan_id, { status: 400, code: 'SSRF_BLOCKED', refund: true, report: { x: 1 } });
    const q = await db.query<{ scans: number }>('select scans from scan.quota_day');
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
      (await db.query<{ scans: number }>('select scans from scan.quota_day')).rows[0].scans,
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
      insert into scan.scan_request (host, mode, ip_key, created_at) values
        ('old.test','quick',repeat('1',64), now() - interval '15 days'), ('new.test','quick',repeat('1',64), now() - interval '2 days');
      insert into scan.scan_cache values ('old.test','quick','{}', now() - interval '3 days'), ('new.test','quick','{}', now());
    `);
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toEqual({ quota_day: 1, global_day: 1, scan_request: 1, scan_cache: 1 });
    expect((await db.query('select 1 from scan.quota_day')).rows).toHaveLength(2);
    expect((await db.query('select 1 from scan.global_day')).rows).toHaveLength(1);
  });
});

describe('who may call what', () => {
  const rpcs = [
    `select public.scan_begin('${KEY}','x.test','quick',3,30,300,0)`,
    `select public.scan_finish('00000000-0000-0000-0000-000000000000',200,'OK',1,1,1,null,false,null)`,
    `select public.scan_maintenance()`,
  ];

  it.each(['anon', 'authenticated'])(
    '%s is refused on every function and every table',
    async (role) => {
      await db.exec(`set role ${role}`);
      try {
        for (const sql of rpcs) {
          await expect(db.query(sql)).rejects.toThrow(/permission denied/);
        }
        for (const t of ['quota_day', 'global_day', 'scan_request', 'scan_cache']) {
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
    expect(t.rows).toHaveLength(4);
    expect(t.rows.every((r) => r.relrowsecurity)).toBe(true);
    expect(
      (await db.query(`select 1 from pg_policies where schemaname = 'scan'`)).rows,
    ).toHaveLength(0);
    const f = await db.query<{ proname: string; prosecdef: boolean; proconfig: string[] }>(
      `select proname, prosecdef, proconfig from pg_proc where proname like 'scan\\_%' order by 1`,
    );
    expect(f.rows.map((r) => r.proname)).toEqual(['scan_begin', 'scan_finish', 'scan_maintenance']);
    for (const r of f.rows) {
      expect(r.prosecdef).toBe(true);
      expect(r.proconfig).toContain('search_path=""');
    }
  });
});
