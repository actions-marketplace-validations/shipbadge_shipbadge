/**
 * The real migration SQL, run on an in-process Postgres (PGlite): decisions, refunds, cache, purge,
 * and who may call what. The live preview checks (docs/QUOTA-CHECKS.md) repeat the important ones
 * against the deployed backend.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { scanPublicEnvNames } from '../lib/scanner/rules/publicEnv';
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
    'truncate scan.quota_day, scan.global_day, scan.scan_request, scan.scan_cache, scan.shared_report, scan.target_day, scan.interest_day',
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
      target_day: 0,
      interest_day: 0,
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
  const ageOf = (id: unknown, interval = '6 minutes') =>
    db.query(
      `update scan.scan_request set created_at = now() - interval '${interval}' where id = $1::uuid`,
      [id],
    );
  const release = async () =>
    (await db.query<{ r: J }>('select public.scan_release_abandoned() as r')).rows[0].r;

  it('scan_release_abandoned frees ONE scan older than 5 minutes per call and gives its slots back', async () => {
    await reset();
    const old = await begin({ host: 'old-start.test' });
    const older = await begin({ host: 'older-start.test', key: '8'.repeat(64) });
    const fresh = await begin({ host: 'fresh-start.test', key: '9'.repeat(64) });
    await ageOf(old.scan_id, '6 minutes');
    await ageOf(older.scan_id, '1 hour');
    expect(await release()).toEqual({ released: true }); // the oldest first
    const status = async () =>
      Object.fromEntries(
        (
          await db.query<{ id: string; status: number | null; code: string | null }>(
            'select id, status, code from scan.scan_request',
          )
        ).rows.map((x) => [x.id, x]),
      );
    let byId = await status();
    expect(byId[String(older.scan_id)]).toMatchObject({ status: 0, code: 'ABANDONED' });
    expect(byId[String(old.scan_id)].status).toBeNull(); // one per call
    expect(await release()).toEqual({ released: true });
    byId = await status();
    expect(byId[String(old.scan_id)]).toMatchObject({ status: 0, code: 'ABANDONED' });
    expect(byId[String(fresh.scan_id)].status).toBeNull(); // 5 minutes not reached
    // nothing else is abandoned: a no-op, repeatedly
    expect(await release()).toEqual({ released: false });
    expect(await release()).toEqual({ released: false });
    // old's client row is back to 0; the network row (shared by all three) still holds the fresh one
    const q = await db.query<{ ip_key: string; scans: number }>(
      `select ip_key, scans from scan.quota_day where ip_key in ('${KEY}', '${'8'.repeat(64)}', '${WIDE}')`,
    );
    const scans = Object.fromEntries(q.rows.map((x) => [x.ip_key, x.scans]));
    expect(scans[KEY]).toBe(0);
    expect(scans['8'.repeat(64)]).toBe(0);
    expect(scans[WIDE]).toBe(1);
    expect(
      (await db.query<{ scans: number }>('select scans from scan.global_day')).rows[0].scans,
    ).toBe(1);
    // finishing a released scan later changes nothing (idempotent)
    expect(await finish(old.scan_id, { refund: true })).toMatchObject({ ok: false });
    expect(
      (await db.query<{ scans: number }>('select scans from scan.global_day')).rows[0].scans,
    ).toBe(1);
  });

  it('scan_maintenance purges only: it leaves an abandoned scan alone and reports abandoned 0', async () => {
    await reset();
    const a = await begin({ host: 'purge-only.test' });
    await ageOf(a.scan_id, '1 hour');
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toMatchObject({ abandoned: 0 });
    const s = await db.query<{ status: number | null }>('select status from scan.scan_request');
    expect(s.rows[0].status).toBeNull();
    expect(await release()).toEqual({ released: true });
  });

  it('the new function pins search_path and lock_timeout and is service_role only', async () => {
    const f = await db.query<{
      prosecdef: boolean;
      proconfig: string[];
      svc: boolean;
      other: boolean;
    }>(
      `select prosecdef, proconfig,
              has_function_privilege('service_role', oid, 'execute') svc,
              (has_function_privilege('anon', oid, 'execute')
               or has_function_privilege('authenticated', oid, 'execute')
               or has_function_privilege('public', oid, 'execute')) other
         from pg_proc where proname = 'scan_release_abandoned'`,
    );
    expect(f.rows[0].prosecdef).toBe(true);
    expect(f.rows[0].proconfig).toEqual(
      expect.arrayContaining(['search_path=""', 'lock_timeout=5s']),
    );
    expect(f.rows[0].svc).toBe(true);
    expect(f.rows[0].other).toBe(false);
  });
});

describe('who may call what', () => {
  const rpcs = [
    `select public.scan_begin('${KEY}','${WIDE}','x.test','quick',3,30,30,300,0)`,
    `select public.scan_finish('00000000-0000-0000-0000-000000000000',200,'OK',1,1,1,null,false,null)`,
    `select public.scan_maintenance()`,
    `select public.share_create('${'A'.repeat(22)}','${KEY}','${WIDE}','x.test','quick','scan-id-1',10,30,300,30,172800)`,
    `select public.share_get('${'A'.repeat(22)}')`,
    `select public.share_delete('${'A'.repeat(22)}')`,
    `select public.interest_count('${KEY}','${WIDE}','team', 5000)`,
    `select public.interest_daily(60)`,
    `select public.scan_release_abandoned()`,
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
          'target_day',
          'interest_day',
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
      await expect(db.query(rpcs[5])).resolves.toBeDefined();
      await expect(db.query(rpcs[6])).resolves.toBeDefined();
      await expect(db.query(rpcs[8])).resolves.toBeDefined();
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
    expect(t.rows).toHaveLength(7);
    expect(t.rows.every((r) => r.relrowsecurity)).toBe(true);
    expect(
      (await db.query(`select 1 from pg_policies where schemaname = 'scan'`)).rows,
    ).toHaveLength(0);
    const f = await db.query<{ proname: string; prosecdef: boolean; proconfig: string[] }>(
      `select proname, prosecdef, proconfig from pg_proc where proname like 'scan\\_%' order by 1`,
    );
    expect(f.rows.map((r) => r.proname)).toEqual([
      'scan_begin',
      'scan_finish',
      'scan_maintenance',
      'scan_release_abandoned',
    ]);
    // the old scan_begin signature is gone
    expect(f.rows.filter((r) => r.proname === 'scan_begin')).toHaveLength(1);
    for (const r of f.rows) {
      expect(r.prosecdef).toBe(true);
      expect(r.proconfig).toContain('search_path=""');
    }
  });
});

describe('share_create / share_get / share_delete', () => {
  const ID = 'AbCdEfGhIjKlMnOpQrStUv';
  const ID2 = 'ZyXwVuTsRqPoNmLkJiHgFe';
  const SID = 'scan-aaaa-1111';
  const rep = (scanId = SID, extra: Record<string, unknown> = {}) => ({
    meta: {
      scanId,
      targetUrl: 'https://shared.test/',
      scannedUrl: 'https://shared.test/?session=abc123',
    },
    summary: { score: 90 },
    findings: [
      {
        id: 's1',
        category: 'secret',
        title: 'Likely API key in client bundle',
        evidence: 'Redacted preview: abcd…wxyz (assigned to api key)',
        location: 'https://shared.test/static/app.js?v=1',
      },
      {
        id: 'h1',
        category: 'headers',
        title: 'Missing header',
        evidence: 'none',
        location: 'https://shared.test/page?token=zzz#frag',
      },
      { id: 'n1', category: 'tls', title: 'No location', evidence: 'x' },
    ],
    ...extra,
  });

  async function cacheReport(host = 'shared.test', report: unknown = rep()) {
    const b = await begin({
      host,
      key: '5'.repeat(64),
      limit: 100,
      wideLimit: 1000,
      cap: 1000,
      ceiling: 1000,
      ttl: 0,
    });
    await finish(b.scan_id, { report });
  }
  async function create(over: Partial<Record<string, unknown>> = {}): Promise<J> {
    const a = {
      id: ID,
      key: KEY,
      wide: WIDE,
      host: 'shared.test',
      sid: SID,
      client: 10,
      wideCap: 30,
      global: 300,
      days: 30,
      maxAge: 172800,
      ...over,
    };
    const r = await db.query<{ r: J }>(
      `select public.share_create($1,$2,$3,$4,'quick',$5,$6,$7,$8,$9,$10) as r`,
      [a.id, a.key, a.wide, a.host, a.sid, a.client, a.wideCap, a.global, a.days, a.maxAge],
    );
    return r.rows[0].r;
  }
  const get = async (id: string) =>
    (await db.query<{ r: J | null }>('select public.share_get($1) as r', [id])).rows[0].r;

  it('copies the cached report, masks secrets, strips queries and the scan id, returns it by id', async () => {
    await reset();
    await cacheReport();
    const made = await create();
    expect(made).toMatchObject({ decision: 'created', id: ID });
    const days = (new Date(String(made.expires_at)).getTime() - Date.now()) / 86_400_000;
    expect(days).toBeGreaterThan(29.9);
    expect(days).toBeLessThanOrEqual(30);
    const got = await get(ID);
    expect(got).toMatchObject({ host: 'shared.test' });
    const report = got!.report as {
      meta: Record<string, unknown>;
      findings: Record<string, unknown>[];
    };
    expect(report.meta).toEqual({
      targetUrl: 'https://shared.test/',
      scannedUrl: 'https://shared.test/',
    });
    const [secret, header, bare] = report.findings;
    expect(secret).toEqual({
      id: 's1',
      category: 'secret',
      title: 'Likely API key in client bundle',
      evidence: 'Secret detected in a client-side bundle. Location hidden in shared reports.',
    });
    expect(header.location).toBe('https://shared.test/page');
    expect(bare).toEqual({ id: 'n1', category: 'tls', title: 'No location', evidence: 'x' });
    expect(JSON.stringify(report)).not.toMatch(/abcd|app\.js|abc123|zzz/);
  });

  it('masks a public-env-name finding like every other secret finding', async () => {
    const value = `${'Qw3rTy9uIo'.repeat(3)}Zx`;
    const html = `<script id="__NEXT_DATA__">${JSON.stringify({ NEXT_PUBLIC_API_SECRET: value })}</script>`;
    const [real] = scanPublicEnvNames(html, 'https://shared.test/?token=zzz');
    expect(real.category).toBe('secret');
    await reset();
    await cacheReport('shared.test', {
      ...rep(),
      findings: [real],
    });
    await create();
    const got = await get(ID);
    const [masked] = (got!.report as { findings: Record<string, unknown>[] }).findings;
    expect(masked.location).toBeUndefined();
    expect(masked.evidence).toBe(
      'Secret detected in a client-side bundle. Location hidden in shared reports.',
    );
    expect(masked.ruleId).toBe('secret.public_env_name');
    expect(JSON.stringify(got)).not.toMatch(/Qw3r|NEXT_PUBLIC_API_SECRET|zzz/);
  });

  it('the cached row is untouched by a share', async () => {
    await reset();
    await cacheReport();
    await create();
    const c = await db.query<{ report: { meta: { scanId: string } } }>(
      'select report from scan.scan_cache',
    );
    expect(c.rows[0].report.meta.scanId).toBe(SID);
  });

  it('there is no way to pass a report: only a cached report of that host can be shared', async () => {
    await reset();
    expect(await create({ host: 'never-scanned.test' })).toMatchObject({ decision: 'not_found' });
    expect(await get(ID)).toBeNull();
    await expect(
      db.query(`select public.share_create($1,$2,$3,'x','quick','s',1,1,1,1,1,'{"x":1}'::jsonb)`, [
        ID,
        KEY,
        WIDE,
      ]),
    ).rejects.toThrow();
  });

  it('replaced: a cached report with another scan id than the token is refused, and nothing is counted', async () => {
    await reset();
    await cacheReport('shared.test', rep('scan-bbbb-2222'));
    expect(await create({ sid: SID })).toMatchObject({ decision: 'replaced' });
    expect((await db.query('select 1 from scan.shared_report')).rows).toHaveLength(0);
    expect(
      (await db.query(`select 1 from scan.quota_day where ip_key = '${KEY}'`)).rows,
    ).toHaveLength(0);
    // a report with no scan id at all can never match
    await cacheReport('shared.test', { meta: { targetUrl: 'https://shared.test/' } });
    expect(await create()).toMatchObject({ decision: 'replaced' });
  });

  it('stale: a cache row older than the maximum age is refused', async () => {
    await reset();
    await cacheReport();
    await db.query(`update scan.scan_cache set created_at = now() - interval '3 days'`);
    expect(await create()).toMatchObject({ decision: 'not_found' });
    await db.query(`update scan.scan_cache set created_at = now() - interval '1 hour'`);
    expect(await create({ maxAge: 60 })).toMatchObject({ decision: 'not_found' });
    expect(await create({ maxAge: 7200 })).toMatchObject({ decision: 'created' });
  });

  it('dedupe: the same (host, scan) returns the existing unexpired share and counts nothing', async () => {
    await reset();
    await cacheReport();
    expect(await create()).toMatchObject({ decision: 'created', id: ID });
    const again = await create({ id: ID2 });
    expect(again).toMatchObject({ decision: 'created', id: ID, existing: true });
    expect((await db.query('select 1 from scan.shared_report')).rows).toHaveLength(1);
    const q = await db.query<{ shares: number }>(
      `select shares from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(q.rows[0].shares).toBe(1);
    // once it has expired, a new share is made
    await db.query(`update scan.shared_report set expires_at = now() - interval '1 second'`);
    expect(await create({ id: ID2 })).toMatchObject({ decision: 'created', id: ID2 });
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

  it('refuses a bad id, ttl, scan id or client key', async () => {
    await reset();
    await cacheReport();
    await expect(create({ id: 'bad id' })).rejects.toThrow(/bad id/);
    await expect(create({ days: 31 })).rejects.toThrow(/bad ttl/);
    await expect(create({ days: 0 })).rejects.toThrow(/bad ttl/);
    await expect(create({ sid: '' })).rejects.toThrow(/bad scan id/);
    await expect(create({ key: 'short' })).rejects.toThrow(/ip_key and wide_key required/);
    await expect(create({ wide: KEY })).rejects.toThrow(/ip_key and wide_key required/);
  });

  it('the per-client daily cap counts attempts, and spends no scan or request', async () => {
    await reset();
    await cacheReport();
    const ids = ['A', 'B', 'C', 'D'].map((c) => c.repeat(22));
    // each share needs its own scan id to avoid dedupe
    const results: string[] = [];
    for (const [i, id] of ids.slice(0, 3).entries()) {
      await cacheReport('shared.test', rep(`scan-cap-${i}-xxxx`));
      results.push(String((await create({ id, sid: `scan-cap-${i}-xxxx`, client: 2 })).decision));
    }
    expect(results).toEqual(['created', 'created', 'daily_limit']);
    expect(await get(ids[2])).toBeNull();
    await cacheReport('shared.test', rep('scan-cap-9-xxxx'));
    expect(
      await create({ id: ids[3], sid: 'scan-cap-9-xxxx', client: 2, key: '7'.repeat(64) }),
    ).toMatchObject({ decision: 'created' });
    const q = await db.query<{ scans: number; requests: number; shares: number }>(
      `select scans, requests, shares from scan.quota_day where ip_key = '${KEY}'`,
    );
    expect(q.rows[0]).toEqual({ scans: 0, requests: 0, shares: 3 });
  });

  it('the per-network and the global daily caps stop shares too', async () => {
    await reset();
    const run = async (n: number, over: Partial<Record<string, unknown>>) => {
      await cacheReport('shared.test', rep(`scan-n-${n}-xxxxxx`));
      return String(
        (
          await create({
            id: String(n).repeat(22),
            sid: `scan-n-${n}-xxxxxx`,
            key: String(n).repeat(64),
            ...over,
          })
        ).decision,
      );
    };
    // three different clients in one network (same wide key), network cap 2
    expect(await run(1, { wideCap: 2 })).toBe('created');
    expect(await run(2, { wideCap: 2 })).toBe('created');
    expect(await run(3, { wideCap: 2 })).toBe('daily_limit');
    // another network is fine; the whole service allows 3 in total
    expect(await run(4, { wide: 'e'.repeat(64), global: 3 })).toBe('daily_limit');
    const g = await db.query<{ shares: number }>('select shares from scan.global_day');
    expect(g.rows[0].shares).toBe(4);
  });

  it('share_delete removes a share and says whether it did', async () => {
    await reset();
    await cacheReport();
    await create();
    expect(
      (await db.query<{ r: J }>('select public.share_delete($1) as r', [ID])).rows[0].r,
    ).toEqual({ deleted: true });
    expect(await get(ID)).toBeNull();
    expect(
      (await db.query<{ r: J }>('select public.share_delete($1) as r', [ID])).rows[0].r,
    ).toEqual({ deleted: false });
    expect(
      (await db.query<{ r: J }>('select public.share_delete($1) as r', ['nope'])).rows[0].r,
    ).toEqual({ deleted: false });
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

describe('per-target daily cap (scan_begin)', () => {
  const ipN = (n: number) => String(n).repeat(64).slice(0, 64);
  /** Each client gets its own network unless a test says otherwise. */
  const wideN = (n: number) => 'w' + String(n).repeat(63).slice(0, 63);
  async function beginT(
    n: number,
    t: Partial<Record<string, unknown>> = {},
    keys: { key?: string; wide?: string } = {},
  ): Promise<J> {
    const a = {
      host: 'cap.test',
      cap: 3,
      exempt: false,
      popular: 3600,
      stale: 172800,
      ttl: 600,
      global: 300,
      ...t,
    };
    const r = await db.query<{ r: J }>(
      `select public.scan_begin($1,$2,$3,'quick',$4,$5,$6,$7,$8,$9,$10,$11,$12) as r`,
      [
        keys.key ?? ipN(n),
        keys.wide ?? wideN(n),
        a.host,
        100,
        1000,
        1000,
        a.global,
        a.ttl,
        a.cap,
        a.exempt,
        a.popular,
        a.stale,
      ],
    );
    return r.rows[0].r;
  }
  /** Use up this hour's trickle, so a capped target answers like one that is capped for good. */
  const burnTrickle = (host: string) =>
    db.query(
      `update scan.target_day set last_trickle_at = now() where target_key = $1 and day = (now() at time zone 'utc')::date`,
      [host],
    );
  const targetScans = async (key: string) =>
    (
      await db.query<{ scans: number }>(`select scans from scan.target_day where target_key = $1`, [
        key,
      ])
    ).rows[0]?.scans;

  it('allows the cap, then target_cap with no report, spending nothing for the requester', async () => {
    await reset();
    for (let i = 1; i <= 3; i++) expect((await beginT(i, { ttl: 0 })).decision).toBe('allowed');
    await burnTrickle('cap.test');
    const before = await db.query<{ scans: number }>('select scans from scan.global_day');
    const r = await beginT(4, { ttl: 0 });
    expect(r.decision).toBe('target_cap');
    expect(r.report).toBeUndefined();
    expect(Number(r.retry_after)).toBeGreaterThan(0);
    expect(Number(r.retry_after)).toBeLessThanOrEqual(86400);
    const q = await db.query<{ scans: number }>(
      'select scans from scan.quota_day where ip_key = $1',
      [ipN(4)],
    );
    expect(q.rows[0].scans).toBe(0);
    const after = await db.query<{ scans: number }>('select scans from scan.global_day');
    expect(after.rows[0].scans).toBe(before.rows[0].scans);
    expect(await targetScans('cap.test')).toBe(3);
  });

  it('serves the stored report (any age within retention) when capped, nothing older', async () => {
    await reset();
    const first = await beginT(1, { ttl: 0 });
    await finish(first.scan_id, { report: { summary: { score: 5 } } });
    await beginT(2, { ttl: 0 });
    await beginT(3, { ttl: 0 });
    await db.exec(`update scan.scan_cache set created_at = now() - interval '30 hours'`);
    await burnTrickle('cap.test');
    const r = await beginT(4);
    expect(r.decision).toBe('target_cap');
    expect(r.report).toEqual({ summary: { score: 5 } });
    expect(typeof r.cached_at).toBe('string');
    await db.exec(`update scan.scan_cache set created_at = now() - interval '3 days'`);
    expect((await beginT(5)).report).toBeUndefined();
  });

  it('example targets are exempt: no counter row, never capped', async () => {
    await reset();
    for (let i = 1; i <= 6; i++) {
      expect((await beginT(i, { exempt: true, host: 'ex.test', ttl: 0 })).decision).toBe('allowed');
    }
    expect((await db.query('select 1 from scan.target_day')).rows).toHaveLength(0);
  });

  it('p_target_cap of 0 disables the cap; a huge cap is clamped, not an error', async () => {
    await reset();
    for (let i = 1; i <= 4; i++)
      expect((await beginT(i, { cap: 0, ttl: 0 })).decision).toBe('allowed');
    expect((await beginT(5, { cap: 2_000_000, host: 'big.test', ttl: 0 })).decision).toBe(
      'allowed',
    );
  });

  it('keys by host, and host:http is a different target', async () => {
    await reset();
    for (let i = 1; i <= 3; i++) await beginT(i, { ttl: 0, host: 'same.test' });
    await burnTrickle('same.test');
    expect((await beginT(4, { ttl: 0, host: 'same.test' })).decision).toBe('target_cap');
    expect((await beginT(4, { ttl: 0, host: 'same.test:http' })).decision).toBe('allowed');
    expect((await beginT(4, { ttl: 0, host: 'other.test' })).decision).toBe('allowed');
  });

  it('a cache hit does not count against the target', async () => {
    await reset();
    const first = await beginT(1, { host: 'hit.test' });
    await finish(first.scan_id, { report: { x: 1 } });
    for (let i = 2; i <= 8; i++)
      expect((await beginT(i, { host: 'hit.test' })).decision).toBe('cache_hit');
    expect(await targetScans('hit.test')).toBe(1);
  });

  it('a refund gives the target slot back; so does an abandoned scan; an exempt or uncapped scan gives back nothing', async () => {
    await reset();
    const a = await beginT(1, { host: 'ref.test', ttl: 0 });
    await finish(a.scan_id, { status: 400, code: 'DNS_NOT_FOUND', refund: true });
    expect(await targetScans('ref.test')).toBe(0);
    const b = await beginT(2, { host: 'ref.test', ttl: 0 });
    await db.query(
      `update scan.scan_request set created_at = now() - interval '6 minutes' where id = $1::uuid`,
      [b.scan_id],
    );
    await db.query('select public.scan_release_abandoned()');
    expect(await targetScans('ref.test')).toBe(0);
    // another target already holds 2; an uncapped scan of it that is refunded must not take one back
    await beginT(3, { host: 'other.test', ttl: 0 });
    await beginT(4, { host: 'other.test', ttl: 0 });
    const free = await beginT(5, { host: 'other.test', ttl: 0, cap: 0 });
    await finish(free.scan_id, { status: 400, code: 'DNS_NOT_FOUND', refund: true });
    expect(await targetScans('other.test')).toBe(2);
  });

  it('when the global cap refuses, the target slot is not kept', async () => {
    await reset();
    await beginT(1, { host: 'gl1.test', global: 1, ttl: 0 });
    expect((await beginT(2, { host: 'gl2.test', global: 1, ttl: 0 })).decision).toBe('global_cap');
    expect(await targetScans('gl2.test')).toBe(0);
  });

  it('20 requests for one target in a row never exceed the cap (atomic SQL; PGlite has one connection)', async () => {
    await reset();
    const results: J[] = [];
    for (let i = 1; i <= 20; i++) {
      results.push(await beginT(i, { host: 'race.test', cap: 5, ttl: 0 }));
      if (i === 5) await burnTrickle('race.test');
    }
    expect(results.filter((r) => r.decision === 'allowed')).toHaveLength(5);
    expect(results.filter((r) => r.decision === 'target_cap')).toHaveLength(15);
    expect(await targetScans('race.test')).toBe(5);
  });

  it('one network may take at most 3 live scans of one target per day; others are unaffected', async () => {
    await reset();
    const wide = 'n'.repeat(64);
    for (let i = 1; i <= 3; i++)
      expect((await beginT(i, { host: 'net.test', cap: 50, ttl: 0 }, { wide })).decision).toBe(
        'allowed',
      );
    const fourth = await beginT(4, { host: 'net.test', cap: 50, ttl: 0 }, { wide });
    expect(fourth.decision).toBe('target_cap');
    // its own quota is not spent, and no target slot was taken
    expect(
      (
        await db.query<{ scans: number }>('select scans from scan.quota_day where ip_key = $1', [
          ipN(4),
        ])
      ).rows[0].scans,
    ).toBe(0);
    expect(await targetScans('net.test')).toBe(3);
    expect((await beginT(5, { host: 'net.test', cap: 50, ttl: 0 })).decision).toBe('allowed');
    // with a stored report the network gets it, whatever its age
    const done = await db.query<{ id: string }>(`select id from scan.scan_request limit 1`);
    await finish(done.rows[0].id, { report: { r: 1 } });
    await db.exec(`update scan.scan_cache set created_at = now() - interval '5 hours'`);
    const again = await beginT(6, { host: 'net.test', cap: 50, ttl: 0 }, { wide });
    expect(again).toMatchObject({ decision: 'target_cap', report: { r: 1 } });
  });

  it('the trickle: a capped target lets exactly one live scan per hour through once its report is over 60 minutes old', async () => {
    await reset();
    const first = await beginT(1, { host: 'trick.test', cap: 2, ttl: 0 });
    await finish(first.scan_id, { report: { v: 1 } });
    await beginT(2, { host: 'trick.test', cap: 2, ttl: 0 });
    // capped, report is fresh: served from the cache, no trickle
    expect(await beginT(3, { host: 'trick.test', cap: 2 })).toMatchObject({
      decision: 'cache_hit',
      report: { v: 1 },
    });
    // 30 minutes old (past the 10-minute cache, inside 60): the capped answer, still no trickle
    await db.exec(`update scan.scan_cache set created_at = now() - interval '30 minutes'`);
    expect(await beginT(8, { host: 'trick.test', cap: 2 })).toMatchObject({
      decision: 'target_cap',
      report: { v: 1 },
    });
    await db.exec(`update scan.scan_cache set created_at = now() - interval '2 hours'`);
    // report is older than 60 minutes: exactly one request wins the trickle
    const win = await beginT(4, { host: 'trick.test', cap: 2 });
    expect(win.decision).toBe('allowed');
    const lose = await beginT(5, { host: 'trick.test', cap: 2 });
    expect(lose).toMatchObject({ decision: 'target_cap', report: { v: 1 } });
    // the trickle scan is not a counted slot: finishing it fresh makes the report new again
    expect(await targetScans('trick.test')).toBe(2);
    await finish(win.scan_id, { report: { v: 2 } });
    expect(await beginT(6, { host: 'trick.test', cap: 2 })).toMatchObject({
      decision: 'cache_hit',
      report: { v: 2 },
    });
    // an hour later the next trickle is allowed again; a refunded trickle does not take a slot back
    await db.exec(`update scan.scan_cache set created_at = now() - interval '2 hours'`);
    await db.exec(`update scan.target_day set last_trickle_at = now() - interval '61 minutes'`);
    const next = await beginT(7, { host: 'trick.test', cap: 2 });
    expect(next.decision).toBe('allowed');
    await finish(next.scan_id, { status: 400, code: 'DNS_NOT_FOUND', refund: true });
    expect(await targetScans('trick.test')).toBe(2);
  });

  it('with no stored report at all a capped target still trickles one scan per hour', async () => {
    await reset();
    for (let i = 1; i <= 2; i++) await beginT(i, { host: 'bare.test', cap: 2, ttl: 0 });
    expect((await beginT(3, { host: 'bare.test', cap: 2 })).decision).toBe('allowed');
    expect((await beginT(4, { host: 'bare.test', cap: 2 })).decision).toBe('target_cap');
  });

  it('a requester at their own limit still gets the stale report of a capped target', async () => {
    await reset();
    const first = await beginT(1, { host: 'lim.test', cap: 1, ttl: 0 });
    await finish(first.scan_id, { report: { s: 1 } });
    await db.exec(`update scan.scan_cache set created_at = now() - interval '30 minutes'`);
    const r = await db.query<{ r: J }>(
      `select public.scan_begin($1,$2,'lim.test','quick',0,1000,1000,300,600,1,false,3600,172800) as r`,
      [ipN(9), wideN(9)],
    );
    expect(r.rows[0].r).toMatchObject({ decision: 'target_cap', report: { s: 1 } });
    // an uncapped target still reports the client's own limit
    const u = await db.query<{ r: J }>(
      `select public.scan_begin($1,$2,'free.test','quick',0,1000,1000,300,600,1,false,3600,172800) as r`,
      [ipN(9), wideN(9)],
    );
    expect(u.rows[0].r.decision).toBe('daily_limit');
  });

  it('maintenance purges old target_day rows only', async () => {
    await reset();
    await db.exec(`insert into scan.target_day (target_key, day, scans) values
      ('old.test', (now() at time zone 'utc')::date - 3, 4), ('now.test', (now() at time zone 'utc')::date, 1)`);
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toMatchObject({ target_day: 1 });
    expect((await db.query('select 1 from scan.target_day')).rows).toHaveLength(1);
  });
});

describe('lock order', () => {
  const src = async (name: string) =>
    (
      await db.query<{ src: string }>(`select prosrc as src from pg_proc where proname = $1`, [
        name,
      ])
    ).rows[0].src;

  it('every function that touches the counters takes client -> network -> target -> global', async () => {
    // release_scan: two ordered quota_day updates (client key, then network key), then target, then global
    const r = await src('release_scan');
    const client = r.indexOf('q.ip_key = p_ip_key');
    const wide = r.indexOf('q.ip_key = p_wide_key');
    const t = r.indexOf('scan.target_day');
    const g = r.indexOf('scan.global_day');
    expect(client).toBeGreaterThan(-1);
    expect(client).toBeLessThan(wide);
    expect(wide).toBeLessThan(t);
    expect(t).toBeLessThan(g);
    // no single update takes both quota rows at once, in whatever order the index returns them
    expect(r).not.toMatch(/ip_key\s+in\s*\(/i);
    // and the functions pin a lock timeout
    const f = await db.query<{ proname: string; proconfig: string[] }>(
      `select proname, proconfig from pg_proc where proname in ('scan_begin','scan_finish','scan_maintenance','interest_count')`,
    );
    for (const row of f.rows) expect(row.proconfig).toContain('lock_timeout=5s');
  });

  it('scan_begin never calls scan_maintenance, and takes its own quota row first', async () => {
    const b = await src('scan_begin');
    expect(b).not.toMatch(/scan_maintenance/);
    expect(b).not.toMatch(/random\(\)/);
    expect(b.indexOf('scan.quota_day')).toBeLessThan(b.indexOf('scan.target_day'));
    expect(b.indexOf('scan.target_day')).toBeLessThan(b.indexOf('scan.global_day'));
  });

  it('the replaced functions keep SECURITY DEFINER, an empty search_path and lock_timeout; scan_begin is service_role only', async () => {
    const f = await db.query<{
      proname: string;
      prosecdef: boolean;
      proconfig: string[];
      args: string;
      anon: boolean;
      auth: boolean;
      svc: boolean;
      pub: boolean;
    }>(
      `select proname, prosecdef, proconfig, pg_get_function_identity_arguments(oid) args,
              has_function_privilege('anon', oid, 'execute') anon,
              has_function_privilege('authenticated', oid, 'execute') auth,
              has_function_privilege('service_role', oid, 'execute') svc,
              has_function_privilege('public', oid, 'execute') pub
         from pg_proc where proname in ('scan_begin', 'release_scan')`,
    );
    expect(f.rows).toHaveLength(2);
    for (const r of f.rows) {
      expect(r.prosecdef).toBe(true);
      expect(r.proconfig).toContain('search_path=""');
      expect(r.anon || r.auth || r.pub).toBe(false);
    }
    const begin = f.rows.find((r) => r.proname === 'scan_begin')!;
    expect(begin.proconfig).toContain('lock_timeout=5s');
    expect(begin.svc).toBe(true);
    expect(begin.args).toBe(
      'p_ip_key text, p_wide_key text, p_host text, p_mode text, p_daily_limit integer, p_wide_limit integer, p_req_ceiling integer, p_global_cap integer, p_cache_ttl_sec integer, p_target_cap integer, p_target_exempt boolean, p_popular_ttl_sec integer, p_stale_max_sec integer',
    );
  });

  it('a refund gives the client and the network row back, each once', async () => {
    await reset();
    const b = await begin({ host: 'lock-refund.test' });
    expect(b.decision).toBe('allowed');
    const rows = () =>
      db.query<{ ip_key: string; scans: number }>(
        `select ip_key, scans from scan.quota_day where ip_key in ($1, $2) order by ip_key`,
        [KEY, WIDE],
      );
    expect((await rows()).rows.map((r) => r.scans)).toEqual([1, 1]);
    await finish(b.scan_id, { status: 400, code: 'SSRF_BLOCKED', refund: true });
    expect((await rows()).rows.map((r) => r.scans)).toEqual([0, 0]);
  });

  it('release_scan with a null or equal network key refunds only the client row', async () => {
    await reset();
    const day = `(now() at time zone 'utc')::date`;
    for (const wide of [null, KEY] as const) {
      await db.exec(`delete from scan.quota_day; delete from scan.global_day;
        insert into scan.quota_day (ip_key, day, scans, requests) values ('${KEY}', ${day}, 2, 2), ('${WIDE}', ${day}, 2, 2);
        insert into scan.global_day (day, scans) values (${day}, 5);`);
      await db.query(`select scan.release_scan($1, $2, 'x.test', false, now())`, [KEY, wide]);
      const q = await db.query<{ ip_key: string; scans: number }>(
        `select ip_key, scans from scan.quota_day order by ip_key`,
      );
      expect(q.rows.find((r) => r.ip_key === KEY)!.scans).toBe(1);
      expect(q.rows.find((r) => r.ip_key === WIDE)!.scans).toBe(2);
      expect(
        Number((await db.query<{ s: number }>('select scans s from scan.global_day')).rows[0].s),
      ).toBe(4);
    }
  });
});

describe('popular targets (3 different networks live-scanned it in an hour)', () => {
  const ipN = (n: number) => String(n).repeat(64).slice(0, 64);
  const call = (n: number, wide = 'w' + String(n).repeat(63).slice(0, 63), ttl = 600) =>
    db
      .query<{ r: J }>(
        `select public.scan_begin($1,$2,'pop.test','quick',100,1000,1000,300,$3,0,false,3600,0) as r`,
        [ipN(n), wide, ttl],
      )
      .then((x) => x.rows[0].r);

  it('keeps a 30-minute-old report for a popular target, but not for a quiet one', async () => {
    await reset();
    // one network scanning three times is not popular
    const a = await call(1, 'a'.repeat(64), 0);
    await finish(a.scan_id, { report: { x: 1 } });
    await call(2, 'a'.repeat(64), 0);
    await call(3, 'a'.repeat(64), 0);
    await db.exec(`update scan.scan_cache set created_at = now() - interval '30 minutes'`);
    expect((await call(4, 'a'.repeat(64))).decision).toBe('allowed');
    // three different networks make it popular
    await reset();
    const b = await call(1, undefined, 0);
    await finish(b.scan_id, { report: { x: 2 } });
    await call(2, undefined, 0);
    await call(3, undefined, 0);
    await db.exec(`update scan.scan_cache set created_at = now() - interval '30 minutes'`);
    expect((await call(4)).decision).toBe('cache_hit');
    // beyond 60 minutes it is gone again
    await db.exec(`update scan.scan_cache set created_at = now() - interval '70 minutes'`);
    expect((await call(5)).decision).not.toBe('cache_hit');
  });
});

describe('interest_count / interest_daily', () => {
  const c = (k: string, w: string, choice = 'team', cap = 5000) =>
    db
      .query<{ r: J }>('select public.interest_count($1,$2,$3,$4) as r', [k, w, choice, cap])
      .then((x) => x.rows[0].r);
  const k = (n: number) => String(n).repeat(64).slice(0, 64);
  const w = (n: number) => 'w' + String(n).repeat(63).slice(0, 63);

  it('counts one answer per client per day, enforces the daily cap, stores only day and counts', async () => {
    await reset();
    await db.exec('truncate scan.interest_day');
    expect(await c(k(1), w(1))).toEqual({ decision: 'counted' });
    expect(await c(k(1), w(1), 'no')).toEqual({ decision: 'duplicate' });
    expect(await c(k(2), w(2), 'no', 2)).toEqual({ decision: 'counted' });
    expect(await c(k(3), w(3), 'team', 2)).toEqual({ decision: 'capped' });
    // a capped client may try again later: its flags were reverted
    expect(await c(k(3), w(3), 'team', 100)).toEqual({ decision: 'counted' });
    const rows = await db.query<{ clicks: number; declines: number }>(
      'select * from scan.interest_day',
    );
    expect(rows.rows).toHaveLength(1);
    expect(rows.rows[0]).toMatchObject({ clicks: 2, declines: 1 });
    const cols = await db.query<{ column_name: string }>(
      `select column_name from information_schema.columns where table_schema = 'scan' and table_name = 'interest_day' order by 1`,
    );
    expect(cols.rows.map((r) => r.column_name)).toEqual(['clicks', 'day', 'declines']);
  });

  it('a network (IPv6 /48 rotation) counts at most 2 answers a day, whatever its clients', async () => {
    await reset();
    await db.exec('truncate scan.interest_day');
    const wide = 'r'.repeat(64);
    expect(await c(k(1), wide)).toEqual({ decision: 'counted' });
    expect(await c(k(2), wide, 'no')).toEqual({ decision: 'counted' });
    expect(await c(k(3), wide)).toEqual({ decision: 'duplicate' });
    expect(await c(k(4), wide)).toEqual({ decision: 'duplicate' });
    expect(
      (await db.query<{ clicks: number; declines: number }>('select * from scan.interest_day'))
        .rows[0],
    ).toMatchObject({
      clicks: 1,
      declines: 1,
    });
    // a refused client left no flag behind: another network is still counted
    expect(await c(k(5), w(5))).toEqual({ decision: 'counted' });
  });

  it('rejects missing keys and unknown choices, and reads back newest first within the window', async () => {
    await reset();
    await db.exec('truncate scan.interest_day');
    await expect(
      db.query(`select public.interest_count(null, '${WIDE}', 'team', 5000)`),
    ).rejects.toThrow(/ip_key and wide_key required/);
    await expect(c(k(1), w(1), 'maybe')).rejects.toThrow(/choice must be/);
    await db.exec(`insert into scan.interest_day values ((now() at time zone 'utc')::date, 4, 1),
      ((now() at time zone 'utc')::date - 59, 2, 0), ((now() at time zone 'utc')::date - 61, 9, 9)`);
    const r = await db.query<{ r: { day: string; yes: number; no: number }[] }>(
      'select public.interest_daily(60) as r',
    );
    expect(r.rows[0].r.map((x) => [x.yes, x.no])).toEqual([
      [4, 1],
      [2, 0],
    ]);
  });

  it('maintenance purges interest_day after 90 days', async () => {
    await reset();
    await db.exec(`insert into scan.interest_day values ((now() at time zone 'utc')::date - 95, 1, 0),
                                                       ((now() at time zone 'utc')::date - 10, 1, 0)`);
    const r = await db.query<{ r: J }>('select public.scan_maintenance() as r');
    expect(r.rows[0].r).toMatchObject({ interest_day: 1 });
  });
});
