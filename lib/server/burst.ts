import 'server-only';

/**
 * Small in-memory burst limiter, one per server instance, in front of the database: a flood from one
 * key is stopped here without a database call. It is not the quota (that lives in Postgres and is
 * shared); it only keeps junk away from the database. The table is capped and evicts its oldest key when full.
 */
const MAX_KEYS = 10_000;

const hits = new Map<string, number[]>();

/** True when this request is within `max` per `windowSec` for the key; false means refuse it. */
export function allowBurst(key: string, max: number, windowSec: number, now = Date.now()): boolean {
  const cutoff = now - windowSec * 1000;
  const list = hits.get(key);
  if (!list) {
    if (hits.size >= MAX_KEYS) {
      // Full: evict the oldest key (Maps keep insertion order) so a new one is always tracked.
      const oldest = hits.keys().next().value;
      if (oldest !== undefined) hits.delete(oldest);
    }
    hits.set(key, [now]);
    return true;
  }
  while (list.length > 0 && list[0] <= cutoff) list.shift();
  if (list.length >= max) return false;
  list.push(now);
  return true;
}

/** Test hook. */
export function resetBurst(): void {
  hits.clear();
}
