/**
 * Production has seen only the first four migrations. This applies them, seeds production-like rows
 * (quota, cache, requests including an unfinished one, a shared report), then applies the new
 * migrations together and checks that nothing was lost and the new functions work on the old rows.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const dir = join(__dirname, '..', 'migrations');
const files = readdirSync(dir)
  .filter((f) => f.endsWith('.sql'))
  .sort();
const NEW = files.filter((f) => /20261210(120000|180000)|20261211000000/.test(f));
const OLD = files.filter((f) => !NEW.includes(f));
const KEY = 'c'.repeat(64);
const WIDE = 'd'.repeat(64);
let db: PGlite;
type J = Record<string, unknown>;

beforeAll(async () => {
  db = new PGlite();
  await db.exec(`create role anon nologin; create role authenticated nologin; create role service_role nologin;
                 grant usage on schema public to anon, authenticated, service_role;`);
  for (const f of OLD) await db.exec(readFileSync(join(dir, f), 'utf8'));
  await db.exec(`
    insert into scan.quota_day (ip_key, day, scans, requests) values ('${KEY}', (now() at time zone 'utc')::date, 2, 5);
    insert into scan.quota_day (ip_key, day, scans, requests) values ('${WIDE}', (now() at time zone 'utc')::date, 2, 5);
    insert into scan.global_day (day, scans) values ((now() at time zone 'utc')::date, 7);
    insert into scan.scan_cache (host, mode, report) values ('old.example', 'quick', '{"summary":{"score":80}}');
    insert into scan.scan_request (host, mode, ip_key, status) values ('old.example', 'quick', '${KEY}', 200);
    insert into scan.scan_request (host, mode, ip_key, created_at) values ('abandoned.example', 'quick', '${KEY}', now() - interval '2 hours');
    insert into scan.shared_report (id, host, expires_at, report)
      values ('${'S'.repeat(22)}', 'old.example', now() + interval '1 day', '{"x":1}');
  `);
  for (const f of NEW) await db.exec(readFileSync(join(dir, f), 'utf8'));
});
afterAll(async () => {
  await db.close();
});

describe('upgrading production-like data with all three new migrations', () => {
  it('applies exactly the three new files on top of the four old ones', () => {
    expect(OLD).toHaveLength(4);
    expect(NEW).toHaveLength(3);
    expect(NEW[2]).toMatch(/lock_order/);
  });

  it('keeps every seeded row', async () => {
    const n = async (t: string) =>
      Number((await db.query<{ c: number }>(`select count(*)::int c from scan.${t}`)).rows[0].c);
    expect(await n('quota_day')).toBe(2);
    expect(await n('scan_cache')).toBe(1);
    expect(await n('scan_request')).toBe(2);
    expect(await n('shared_report')).toBe(1);
    const g = await db.query<{ scans: number }>(`select scans from scan.global_day`);
    expect(g.rows[0].scans).toBe(7);
  });

  it('old rows read as defaults for the new columns', async () => {
    const q = await db.query<{ interest_n: number | null }>(
      `select interest_n from scan.quota_day limit 1`,
    );
    expect(Number(q.rows[0].interest_n ?? 0)).toBe(0);
    const r = await db.query<{ target_counted: boolean | null }>(
      `select target_counted from scan.scan_request where host = 'old.example'`,
    );
    expect(r.rows[0].target_counted ?? false).toBe(false);
  });

  it('serves the old cache row and runs a new scan on the upgraded functions', async () => {
    const hit = await db.query<{ r: J }>(
      `select public.scan_begin($1,$2,'old.example','quick',3,30,30,300,3600,2,false,0,0) as r`,
      [KEY.replace('c', 'e'), WIDE.replace('d', 'f')],
    );
    expect(hit.rows[0].r).toMatchObject({ decision: 'cache_hit' });
    const fresh = await db.query<{ r: J }>(
      `select public.scan_begin($1,$2,'new.example','quick',3,30,30,300,3600,2,false,0,0) as r`,
      [KEY.replace('c', 'e'), WIDE.replace('d', 'f')],
    );
    expect(fresh.rows[0].r).toMatchObject({ decision: 'allowed' });
  });

  it('releasing abandoned scans frees the pre-upgrade request without going negative', async () => {
    await db.query(`select public.scan_release_abandoned()`);
    await db.query(`select public.scan_maintenance()`);
    const r = await db.query<{ status: number | null }>(
      `select status from scan.scan_request where host = 'abandoned.example'`,
    );
    expect(r.rows[0].status).not.toBeNull();
    const q = await db.query<{ scans: number }>(`select min(scans) scans from scan.quota_day`);
    expect(q.rows[0].scans).toBeGreaterThanOrEqual(0);
    const t = await db.query<{ m: number | null }>(`select min(scans) m from scan.target_day`);
    expect(Number(t.rows[0].m ?? 0)).toBeGreaterThanOrEqual(0);
  });

  it('the shared report still opens', async () => {
    const r = await db.query<{ c: number }>(
      `select count(*)::int c from scan.shared_report where id = '${'S'.repeat(22)}'`,
    );
    expect(r.rows[0].c).toBe(1);
  });
});

describe('the lock-order migration on upgraded data', () => {
  it('scan_begin no longer runs maintenance, so an abandoned request is left for the daily run', async () => {
    await db.exec(
      `insert into scan.scan_request (host, mode, ip_key, created_at)
       values ('abandoned2.example', 'quick', '${KEY}', now() - interval '2 hours')`,
    );
    for (let i = 0; i < 300; i++) {
      await db.query(
        `select public.scan_begin($1,$2,'new.example','quick',1000,1000,100000,100000,3600,0,false,0,0)`,
        [KEY.replace('c', 'g'), WIDE.replace('d', 'h')],
      );
    }
    const r = await db.query<{ status: number | null }>(
      `select status from scan.scan_request where host = 'abandoned2.example'`,
    );
    expect(r.rows[0].status).toBeNull();
    await db.query(`select public.scan_maintenance()`);
    // maintenance only purges now: the abandoned scan is still open until it is released
    const still = await db.query<{ status: number | null }>(
      `select status from scan.scan_request where host = 'abandoned2.example'`,
    );
    expect(still.rows[0].status).toBeNull();
    await db.query(`select public.scan_release_abandoned()`);
    const after = await db.query<{ status: number | null }>(
      `select status from scan.scan_request where host = 'abandoned2.example'`,
    );
    expect(after.rows[0].status).toBe(0);
  });

  it('a refund on an upgraded pair of quota rows gives both back', async () => {
    const day = `(now() at time zone 'utc')::date`;
    await db.exec(`insert into scan.quota_day (ip_key, day, scans, requests)
      values ('${'p'.repeat(64)}', ${day}, 1, 1), ('${'q'.repeat(64)}', ${day}, 1, 1)`);
    await db.query(`select scan.release_scan($1, $2, 'x.test', false, now())`, [
      'p'.repeat(64),
      'q'.repeat(64),
    ]);
    const q = await db.query<{ scans: number }>(
      `select scans from scan.quota_day where ip_key in ($1, $2)`,
      ['p'.repeat(64), 'q'.repeat(64)],
    );
    expect(q.rows.map((r) => r.scans)).toEqual([0, 0]);
  });
});
