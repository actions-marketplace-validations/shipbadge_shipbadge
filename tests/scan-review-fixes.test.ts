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
  it('has safe defaults: 3 scans, 30 requests, 300 global, 18 s deadline, 45 s hard timeout', () => {
    expect(validateScannerEnv({ ...KEYED, NODE_ENV: 'test' } as never)).toMatchObject({
      SCAN_DAILY_LIMIT: 3,
      SCAN_DAILY_REQUEST_CEILING: 30,
      SCAN_GLOBAL_DAILY_CAP: 300,
      SCAN_DEADLINE_MS: 18000,
      SCAN_HARD_TIMEOUT_MS: 45000,
      SCAN_MAX_INFLIGHT: 8,
      SCAN_DAILY_LIMIT_WIDE: 30,
      SCAN_CACHE_TTL_SEC: 600,
    });
  });

  it('reads overrides, and treats empty strings as unset', () => {
    expect(
      validateScannerEnv({ ...KEYED, SCAN_GLOBAL_DAILY_CAP: '50', SCAN_DAILY_LIMIT: '' } as never),
    ).toMatchObject({
      SCAN_GLOBAL_DAILY_CAP: 50,
      SCAN_DAILY_LIMIT: 3,
    });
  });

  it('rejects nonsense numbers with a message naming the variable, never exits the process', () => {
    expect(() => validateScannerEnv({ ...KEYED, SCAN_GLOBAL_DAILY_CAP: 'lots' } as never)).toThrow(
      /SCAN_GLOBAL_DAILY_CAP/,
    );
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
      'SCAN_MAX_INFLIGHT',
      'SHARE_DAILY_LIMIT',
    ]);
  });
});

describe('Supabase deep check', () => {
  it('sends the DeploylensBot user agent', async () => {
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
