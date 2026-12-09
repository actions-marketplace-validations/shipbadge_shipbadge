import 'server-only';

/**
 * In-memory daily quota (M2). State lives in one server instance, so it resets on a cold start and
 * is not shared between instances; the Postgres version replaces this in M3 behind the same shape.
 */

export type QuotaDecision =
  | { ok: true; ticket: QuotaTicket }
  | {
      ok: false;
      reason: 'REQUEST_CEILING' | 'DAILY_LIMIT' | 'GLOBAL_CAP';
      retryAfterSeconds: number;
    };

export interface QuotaTicket {
  key: string;
  day: string;
}

export interface QuotaLimits {
  dailyLimit: number;
  requestCeiling: number;
  globalCap: number;
}

interface IpDay {
  scans: number;
  requests: number;
}

const perIp = new Map<string, IpDay>();
const globalScans = new Map<string, number>();

/** UTC calendar day, e.g. "2026-12-09". */
export function utcDay(now = Date.now()): string {
  return new Date(now).toISOString().slice(0, 10);
}

/** Seconds until the next UTC midnight (at least 1). */
export function secondsUntilUtcMidnight(now = Date.now()): number {
  const d = new Date(now);
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - now) / 1000));
}

function prune(today: string): void {
  for (const k of perIp.keys()) if (!k.endsWith(`|${today}`)) perIp.delete(k);
  for (const d of globalScans.keys()) if (d !== today) globalScans.delete(d);
}

/**
 * Count one request and, when allowed, reserve one scan. Synchronous, so two concurrent requests
 * from one IP cannot both pass the last slot.
 */
export function beginScan(key: string, limits: QuotaLimits, now = Date.now()): QuotaDecision {
  const day = utcDay(now);
  prune(day);
  const rowKey = `${key}|${day}`;
  const row = perIp.get(rowKey) ?? { scans: 0, requests: 0 };
  perIp.set(rowKey, row);
  const retryAfterSeconds = secondsUntilUtcMidnight(now);

  row.requests += 1;
  if (row.requests > limits.requestCeiling)
    return { ok: false, reason: 'REQUEST_CEILING', retryAfterSeconds };
  if (row.scans >= limits.dailyLimit)
    return { ok: false, reason: 'DAILY_LIMIT', retryAfterSeconds };
  const global = globalScans.get(day) ?? 0;
  if (global >= limits.globalCap) return { ok: false, reason: 'GLOBAL_CAP', retryAfterSeconds };

  row.scans += 1;
  globalScans.set(day, global + 1);
  return { ok: true, ticket: { key, day } };
}

/** Give a scan slot back: the target was rejected before any request was sent to it. */
export function refundScan(ticket: QuotaTicket): void {
  const row = perIp.get(`${ticket.key}|${ticket.day}`);
  if (row && row.scans > 0) row.scans -= 1;
  const global = globalScans.get(ticket.day);
  if (global && global > 0) globalScans.set(ticket.day, global - 1);
}

/** Test hook. */
export function resetQuota(): void {
  perIp.clear();
  globalScans.clear();
}
