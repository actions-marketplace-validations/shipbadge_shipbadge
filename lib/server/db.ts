import 'server-only';
import { createClient } from '@aws-amplifygen3/backend-client-js';
import { fromNodeProviderChain } from '@aws-sdk/credential-providers';
import { getScannerEnv } from './env';

/**
 * Data API client for the scan quota, signed as service_role with the server's AWS credentials
 * (SigV4 through `fromNodeProviderChain`): there is no secret key. Only the three RPCs below are
 * called; the tables are private. No pg pool: pooled connections would keep the database awake.
 */

export type BeginDecision =
  'allowed' | 'cache_hit' | 'request_ceiling' | 'daily_limit' | 'global_cap';

export interface BeginArgs {
  ipKey: string;
  /** HMAC of the client's IPv4 /24 or IPv6 /48: the wider bucket. */
  wideKey: string;
  wideLimit: number;
  host: string;
  mode: 'quick' | 'deep';
  dailyLimit: number;
  requestCeiling: number;
  globalCap: number;
  cacheTtlSec: number;
}

export interface BeginResult {
  decision: BeginDecision;
  scanId?: string;
  report?: unknown;
  /** When the cached report was stored (ISO), on a cache hit. */
  cachedAt?: string;
  retryAfter: number;
}

export interface FinishArgs {
  scanId: string;
  status: number;
  code: string;
  durationMs: number;
  cpuMs: number;
  score: number | null;
  aiScore: number | null;
  refund: boolean;
  report: unknown | null;
}

export interface ScanDb {
  begin(args: BeginArgs): Promise<BeginResult>;
  finish(args: FinishArgs): Promise<void>;
  maintenance(): Promise<Record<string, number>>;
}

/** The database failed, timed out or answered something unexpected. Callers fail closed. */
export class DbUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DbUnavailableError';
  }
}

/** Postgres renders timestamptz as "2026-12-09T06:01:00.672016+00:00"; the API promises plain ISO 8601 (UTC, ms). */
function toIso(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const t = new Date(value);
  return Number.isNaN(t.getTime()) ? undefined : t.toISOString();
}

const DECISIONS = new Set<string>([
  'allowed',
  'cache_hit',
  'request_ceiling',
  'daily_limit',
  'global_cap',
]);

type Rpc = (
  fn: string,
  args: Record<string, unknown>,
) => PromiseLike<{ data: unknown; error: unknown }>;

/** Build a ScanDb on top of an rpc function (the SDK in production, a stub in tests). */
export function createScanDb(rpc: Rpc, timeouts: { firstMs: number; callMs: number }): ScanDb {
  let warm = false;

  async function call(fn: string, args: Record<string, unknown>): Promise<unknown> {
    const ms = warm ? timeouts.callMs : timeouts.firstMs;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new DbUnavailableError(`${fn} timed out after ${ms}ms`)),
          ms,
        );
      });
      const { data, error } = await Promise.race([Promise.resolve(rpc(fn, args)), timeout]);
      if (error) {
        const code = (error as { code?: unknown }).code;
        throw new DbUnavailableError(`${fn} failed${typeof code === 'string' ? ` (${code})` : ''}`);
      }
      warm = true;
      return data;
    } catch (e) {
      if (e instanceof DbUnavailableError) throw e;
      throw new DbUnavailableError(`${fn} failed`);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    async begin(a) {
      const data = (await call('scan_begin', {
        p_ip_key: a.ipKey,
        p_wide_key: a.wideKey,
        p_host: a.host,
        p_mode: a.mode,
        p_daily_limit: a.dailyLimit,
        p_wide_limit: a.wideLimit,
        p_req_ceiling: a.requestCeiling,
        p_global_cap: a.globalCap,
        p_cache_ttl_sec: a.cacheTtlSec,
      })) as {
        decision?: string;
        scan_id?: string;
        report?: unknown;
        cached_at?: string;
        retry_after?: number;
      } | null;
      if (!data || typeof data.decision !== 'string' || !DECISIONS.has(data.decision)) {
        throw new DbUnavailableError('scan_begin returned an unexpected answer');
      }
      if (data.decision === 'allowed' && typeof data.scan_id !== 'string') {
        throw new DbUnavailableError('scan_begin allowed a scan without an id');
      }
      return {
        decision: data.decision as BeginDecision,
        scanId: data.scan_id,
        report: data.report,
        cachedAt: toIso(data.cached_at),
        retryAfter: typeof data.retry_after === 'number' ? data.retry_after : 0,
      };
    },
    async finish(a) {
      await call('scan_finish', {
        p_id: a.scanId,
        p_status: a.status,
        p_code: a.code,
        p_duration_ms: a.durationMs,
        p_cpu_ms: a.cpuMs,
        p_score: a.score,
        p_ai_score: a.aiScore,
        p_refund: a.refund,
        p_report: a.report,
      });
    },
    async maintenance() {
      const data = await call('scan_maintenance', {});
      if (!data || typeof data !== 'object')
        throw new DbUnavailableError('scan_maintenance returned no counts');
      return data as Record<string, number>;
    },
  };
}

let singleton: ScanDb | undefined;
let override: ScanDb | undefined;

/** The process-wide database handle. Created lazily so a missing backend URL only fails scans. */
export function getScanDb(): ScanDb {
  if (override) return override;
  if (!singleton) {
    const url = process.env.AMPLIFY_BACKEND_URL;
    if (!url) throw new DbUnavailableError('AMPLIFY_BACKEND_URL is not set');
    const env = getScannerEnv();
    const client = createClient(url, { awsCredentialsProvider: fromNodeProviderChain() });
    singleton = createScanDb((fn, args) => client.rpc(fn, args) as never, {
      firstMs: env.DB_FIRST_CALL_TIMEOUT_MS,
      callMs: env.DB_CALL_TIMEOUT_MS,
    });
  }
  return singleton;
}

/** Test hook: use this handle instead of the real one (pass undefined to go back). */
export function setScanDbForTests(db: ScanDb | undefined): void {
  override = db;
}
