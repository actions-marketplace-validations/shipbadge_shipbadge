import { describe, expect, it, vi } from 'vitest';
import { DbUnavailableError, createScanDb } from '../lib/server/db';

const args = {
  ipKey: 'k'.repeat(64),
  wideKey: 'w'.repeat(64),
  wideLimit: 30,
  host: 'example.com',
  mode: 'quick' as const,
  dailyLimit: 3,
  requestCeiling: 30,
  globalCap: 300,
  cacheTtlSec: 3600,
};
const T = { firstMs: 200, callMs: 50 };

describe('createScanDb', () => {
  it('turns the Postgres timestamp of a cache hit into plain ISO 8601', async () => {
    const rpc = vi.fn(async () => ({
      data: {
        decision: 'cache_hit',
        report: {},
        cached_at: '2026-12-09T06:01:00.672016+00:00',
        retry_after: 0,
      },
      error: null,
    }));
    expect((await createScanDb(rpc, T).begin(args)).cachedAt).toBe('2026-12-09T06:01:00.672Z');
  });

  it('maps the arguments and the decision of scan_begin', async () => {
    const rpc = vi.fn(async () => ({
      data: { decision: 'allowed', scan_id: 'id-1', retry_after: 0 },
      error: null,
    }));
    const out = await createScanDb(rpc, T).begin(args);
    expect(out).toEqual({
      decision: 'allowed',
      scanId: 'id-1',
      report: undefined,
      cachedAt: undefined,
      retryAfter: 0,
    });
    expect(rpc).toHaveBeenCalledWith('scan_begin', {
      p_ip_key: args.ipKey,
      p_wide_key: args.wideKey,
      p_host: 'example.com',
      p_mode: 'quick',
      p_daily_limit: 3,
      p_wide_limit: 30,
      p_req_ceiling: 30,
      p_global_cap: 300,
      p_cache_ttl_sec: 3600,
    });
  });

  it('maps scan_finish and scan_maintenance', async () => {
    const rpc = vi.fn(async (fn: string) => ({
      data:
        fn === 'scan_finish'
          ? { ok: true }
          : { quota_day: 1, global_day: 0, scan_request: 2, scan_cache: 3 },
      error: null,
    }));
    const db = createScanDb(rpc, T);
    await db.finish({
      scanId: 'x',
      status: 200,
      code: 'OK',
      durationMs: 5,
      cpuMs: 4,
      score: 80,
      aiScore: null,
      refund: false,
      report: { a: 1 },
    });
    expect(rpc).toHaveBeenCalledWith(
      'scan_finish',
      expect.objectContaining({ p_id: 'x', p_refund: false, p_report: { a: 1 } }),
    );
    expect(await db.maintenance()).toEqual({
      quota_day: 1,
      global_day: 0,
      scan_request: 2,
      scan_cache: 3,
    });
  });

  it('an error from the backend becomes DbUnavailableError, without the message detail', async () => {
    const rpc = vi.fn(async () => ({
      data: null,
      error: { code: '42501', message: 'permission denied for function x' },
    }));
    const p = createScanDb(rpc, T).begin(args);
    await expect(p).rejects.toBeInstanceOf(DbUnavailableError);
    await expect(p).rejects.toThrow(/42501/);
    await expect(p).rejects.not.toThrow(/permission denied for function/);
  });

  it('a throwing client and a hung call both fail, the hung one at the first-call timeout then the shorter one', async () => {
    await expect(
      createScanDb(async () => {
        throw new Error('boom');
      }, T).begin(args),
    ).rejects.toBeInstanceOf(DbUnavailableError);

    let n = 0;
    const rpc = vi.fn(() => {
      n += 1;
      if (n === 2) return new Promise<never>(() => {}); // hangs
      return Promise.resolve({ data: { decision: 'daily_limit', retry_after: 10 }, error: null });
    });
    const db = createScanDb(rpc as never, T);
    await expect(db.begin(args)).resolves.toMatchObject({ decision: 'daily_limit' }); // warms up
    const t = Date.now();
    await expect(db.begin(args)).rejects.toThrow(/timed out after 50ms/);
    expect(Date.now() - t).toBeLessThan(180);
  });

  it('the first call gets the longer timeout', async () => {
    const rpc = vi.fn(() => new Promise<never>(() => {}));
    await expect(createScanDb(rpc as never, T).begin(args)).rejects.toThrow(
      /timed out after 200ms/,
    );
  });

  it.each([null, {}, { decision: 'weird' }, { decision: 'allowed' }])(
    'rejects an unexpected answer %j',
    async (data) => {
      const rpc = vi.fn(async () => ({ data, error: null }));
      await expect(createScanDb(rpc, T).begin(args)).rejects.toBeInstanceOf(DbUnavailableError);
    },
  );
});
