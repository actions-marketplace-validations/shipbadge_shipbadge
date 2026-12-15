/** Review fixes carried over: scanner env never fails startup on odd values, the Supabase probe's user agent. */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { validateScannerEnv } from '../lib/server/env';
import { probeSupabaseRls } from '../lib/scanner/rules/backends';
import { SCANNER_USER_AGENT } from '../lib/scanner/identity';

const KEYED = { QUOTA_HMAC_KEY: 'k'.repeat(48) };

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('scanner env', () => {
  it('has safe defaults: 10 scans, 60 requests, 300 global, 18 s deadline, 45 s hard timeout', () => {
    expect(validateScannerEnv({ ...KEYED, NODE_ENV: 'test' } as never)).toMatchObject({
      SCAN_DAILY_LIMIT: 10,
      SCAN_DAILY_REQUEST_CEILING: 60,
      SCAN_GLOBAL_DAILY_CAP: 300,
      SCAN_DEADLINE_MS: 18000,
      SCAN_HARD_TIMEOUT_MS: 45000,
      SCAN_MAX_INFLIGHT: 8,
      SCAN_DAILY_LIMIT_WIDE: 100,
      SCAN_CACHE_TTL_SEC: 600,
    });
  });

  it('reads overrides, and treats empty strings as unset', () => {
    expect(
      validateScannerEnv({ ...KEYED, SCAN_GLOBAL_DAILY_CAP: '50', SCAN_DAILY_LIMIT: '' } as never),
    ).toMatchObject({
      SCAN_GLOBAL_DAILY_CAP: 50,
      SCAN_DAILY_LIMIT: 10,
    });
  });

  it('capacity settings fall back instead of failing; other nonsense numbers still name the variable', () => {
    for (const bad of ['lots', '0', '-1', '2.5', '100001']) {
      const env = validateScannerEnv({
        ...KEYED,
        SCAN_GLOBAL_DAILY_CAP: bad,
        SCAN_TARGET_DAILY_CAP: bad,
        SCAN_IP_DAILY_LIMIT: bad,
        SCAN_DAILY_LIMIT: bad,
      } as never);
      expect(env).toMatchObject({
        SCAN_GLOBAL_DAILY_CAP: 300,
        SCAN_TARGET_DAILY_CAP: 20,
        SCAN_DAILY_LIMIT: 10,
      });
    }
    expect(() => validateScannerEnv({ ...KEYED, SCAN_DEADLINE_MS: '-5' } as never)).toThrow(
      /SCAN_DEADLINE_MS/,
    );
  });

  it('requires the hard timeout to be longer than the engine deadline', () => {
    expect(() =>
      validateScannerEnv({
        ...KEYED,
        SCAN_HARD_TIMEOUT_MS: '10000',
        SCAN_DEADLINE_MS: '18000',
      } as never),
    ).toThrow(/SCAN_HARD_TIMEOUT_MS: must be greater than SCAN_DEADLINE_MS/);
    expect(() =>
      validateScannerEnv({
        ...KEYED,
        SCAN_HARD_TIMEOUT_MS: '18000',
        SCAN_DEADLINE_MS: '18000',
      } as never),
    ).toThrow();
  });

  it('knows nothing about payments or wallets', async () => {
    const { scannerEnvSchema } = await import('../lib/server/env');
    expect(Object.keys(scannerEnvSchema.shape).sort()).toEqual([
      'DB_CALL_TIMEOUT_MS',
      'DB_FIRST_CALL_TIMEOUT_MS',
      'NODE_ENV',
      'QUOTA_HMAC_KEY',
      'SCANNER_DENYLIST',
      'SCAN_BURST_MAX',
      'SCAN_BURST_WINDOW_SEC',
      'SCAN_CACHE_TTL_SEC',
      'SCAN_DAILY_LIMIT',
      'SCAN_DAILY_LIMIT_WIDE',
      'SCAN_DAILY_REQUEST_CEILING',
      'SCAN_DEADLINE_MS',
      'SCAN_GLOBAL_DAILY_CAP',
      'SCAN_HARD_TIMEOUT_MS',
      'SCAN_IP_DAILY_LIMIT',
      'SCAN_MAX_INFLIGHT',
      'SCAN_TARGET_DAILY_CAP',
    ]);
  });
});

describe('Supabase deep check', () => {
  it('sends the ShipbadgeBot user agent', async () => {
    const fetchImpl = vi.fn(
      async () => new Response('[]', { status: 200 }),
    ) as unknown as typeof fetch;
    await probeSupabaseRls('https://proj.supabase.co', 'anon-key', fetchImpl, 1000);
    const init = (
      fetchImpl as unknown as { mock: { calls: [string, { headers: Record<string, string> }][] } }
    ).mock.calls[0][1];
    expect(init.headers['User-Agent']).toBe(SCANNER_USER_AGENT);
  });
});
