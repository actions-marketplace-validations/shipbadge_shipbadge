import 'server-only';
import { createHmac } from 'node:crypto';
import { quotaIdentity, resolveClientIp } from './clientIp';

/**
 * The quota bucket key: HMAC-SHA256(QUOTA_HMAC_KEY, ipv4 | ipv6 /64), hex. The raw address is never
 * stored or logged; without the key the stored value cannot be turned back into an address.
 */
export function hmacQuotaKey(secret: string, identity: string): string {
  return createHmac('sha256', secret).update(identity).digest('hex');
}

/** Quota key for a request: the HMAC of its client identity, or of "unknown" when none resolves. */
export function quotaKeyForRequest(secret: string, headers: Headers): string {
  const ip = resolveClientIp(headers);
  return hmacQuotaKey(secret, ip ? quotaIdentity(ip) : 'unknown');
}
