import 'server-only';
import { createHmac } from 'node:crypto';
import {
  quotaIdentity,
  resolveClientAddress,
  wideIdentity,
  type ClientAddressSource,
} from './clientIp';

/**
 * The quota bucket key: HMAC-SHA256(QUOTA_HMAC_KEY, ipv4 | ipv6 /64), hex. The raw address is never
 * stored or logged; without the key the stored value cannot be turned back into an address.
 */
export function hmacQuotaKey(secret: string, identity: string): string {
  return createHmac('sha256', secret).update(identity).digest('hex');
}

/**
 * Quota keys for a request: the per-client key (IPv4 or IPv6 /64) and the wider key (IPv4 /24 or
 * IPv6 /48), both HMACs. Undefined when no client address can be resolved: such a request is refused
 * instead of sharing one bucket that a single user could exhaust for everybody.
 */
export function quotaKeysForRequest(
  secret: string,
  headers: Headers,
): { ipKey: string; wideKey: string; source: ClientAddressSource } | undefined {
  const client = resolveClientAddress(headers);
  if (!client) return undefined;
  return {
    ipKey: hmacQuotaKey(secret, quotaIdentity(client.ip)),
    wideKey: hmacQuotaKey(secret, `wide|${wideIdentity(client.ip)}`),
    source: client.source,
  };
}
