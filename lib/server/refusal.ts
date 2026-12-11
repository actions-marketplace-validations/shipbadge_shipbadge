import 'server-only';

/**
 * Per-instance memory of keys the database already refused for the day (daily limit or request
 * ceiling). Until the database's own retry_after passes, further requests from that key are answered
 * without a database call, so a refused client cannot keep the database awake by retrying.
 * Bounded: when full, the oldest entry is evicted.
 */
const MAX_ENTRIES = 10_000;

const refused = new Map<string, { until: number; reason: string }>(); // ipKey -> refusal

/** Seconds left on the refusal for this key, or 0 when it is not (or no longer) refused. */
export function refusedSeconds(ipKey: string, now = Date.now()): number {
  const entry = refused.get(ipKey);
  if (entry === undefined) return 0;
  if (entry.until <= now) {
    refused.delete(ipKey);
    return 0;
  }
  return Math.max(1, Math.ceil((entry.until - now) / 1000));
}

/** Why the key is refused ('daily_limit', 'request_ceiling', ...), or undefined when it is not. */
export function refusedReason(ipKey: string, now = Date.now()): string | undefined {
  return refusedSeconds(ipKey, now) > 0 ? refused.get(ipKey)?.reason : undefined;
}

/** Remember a refusal and its reason for `retryAfterSeconds` (capped at one day). */
export function rememberRefusal(
  ipKey: string,
  retryAfterSeconds: number,
  now = Date.now(),
  reason = 'other',
): void {
  const seconds = Math.min(Math.max(1, Math.floor(retryAfterSeconds)), 86_400);
  refused.delete(ipKey); // re-insert so the entry counts as the newest
  if (refused.size >= MAX_ENTRIES) {
    const oldest = refused.keys().next().value;
    if (oldest !== undefined) refused.delete(oldest);
  }
  refused.set(ipKey, { until: now + seconds * 1000, reason });
}

/** Test hooks. */
export function resetRefusals(): void {
  refused.clear();
}
export function refusalCount(): number {
  return refused.size;
}
