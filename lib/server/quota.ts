import 'server-only';

/**
 * In-memory daily quota (M2). State lives in one server instance, so it resets on a cold start and
 * is not shared between instances; the Postgres version replaces this in M3 behind the same shape.
 */

export type QuotaDecision =
  | { ok: true; ticket: QuotaTicket }
  | {
      ok: false;
      reason: 'REQUEST_CEILING' | 'DAILY_LIMIT' | 'GLOBAL_CAP' | 'TABLE_FULL';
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

/** Hard cap on tracked keys. Beyond it a new key is refused (503) instead of growing the map. */
export const MAX_QUOTA_KEYS = 50_000;

const perIp = new Map<string, IpDay>();
let globalToday = 0;
let currentDay = '';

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

/** Drop every row, but only when the UTC day has changed (a cheap string compare otherwise). */
function rollDay(day: string): void {
  if (day === currentDay) return;
  perIp.clear();
  globalToday = 0;
  currentDay = day;
}

/**
 * Count one request and, when allowed, reserve one scan. Synchronous, so two concurrent requests
 * from one IP cannot both pass the last slot. A refused request leaves no new row behind: only a
 * key that is already tracked has its request count raised.
 */
export function beginScan(key: string, limits: QuotaLimits, now = Date.now()): QuotaDecision {
  const day = utcDay(now);
  rollDay(day);
  const retryAfterSeconds = secondsUntilUtcMidnight(now);

  const existing = perIp.get(key);
  if (!existing && perIp.size >= MAX_QUOTA_KEYS) {
    return { ok: false, reason: 'TABLE_FULL', retryAfterSeconds: 60 };
  }
  const requests = (existing?.requests ?? 0) + 1;
  const scans = existing?.scans ?? 0;

  if (requests > limits.requestCeiling) {
    if (existing) existing.requests = requests;
    return { ok: false, reason: 'REQUEST_CEILING', retryAfterSeconds };
  }
  if (scans >= limits.dailyLimit) {
    if (existing) existing.requests = requests;
    return { ok: false, reason: 'DAILY_LIMIT', retryAfterSeconds };
  }
  if (globalToday >= limits.globalCap) {
    // Refused for a service-wide reason: the caller did not use anything, so no row is created.
    return { ok: false, reason: 'GLOBAL_CAP', retryAfterSeconds };
  }

  const row = existing ?? { scans: 0, requests: 0 };
  row.requests = requests;
  row.scans = scans + 1;
  perIp.set(key, row);
  globalToday += 1;
  return { ok: true, ticket: { key, day } };
}

/** Give a scan slot back: the target was rejected before any request was sent to it. */
export function refundScan(ticket: QuotaTicket): void {
  if (ticket.day !== currentDay) return; // the day rolled over; yesterday's rows are gone
  const row = perIp.get(ticket.key);
  if (row && row.scans > 0) row.scans -= 1;
  if (globalToday > 0) globalToday -= 1;
}

/** Number of tracked keys (tests). */
export function trackedKeys(): number {
  return perIp.size;
}

/** Test hook. */
export function resetQuota(): void {
  perIp.clear();
  globalToday = 0;
  currentDay = '';
}
