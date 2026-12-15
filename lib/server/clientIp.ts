import 'server-only';
import net from 'node:net';
import { isBlockedIp } from '../scanner/ssrf';

/**
 * Client IP resolution for Amplify Gen 3 compute (CloudFront in front).
 *
 * Measured on Gen 3 (M0 spike): CloudFront overwrites a forged `CloudFront-Viewer-Address`, so it is
 * the authoritative source. Fallback: the X-Forwarded-For entry that is 4th from the END (each hop
 * appends the address it saw; everything further left is client-controlled). Never the leftmost
 * XFF entry and never `True-Client-IP`.
 *
 * The free-scan limit is only as good as this address: a visitor whose requests arrive from
 * different addresses (IPv4 and IPv6, a rotating egress pool, a proxy or CDN in front of the site)
 * gets a separate allowance per address. A private, loopback, link-local, CGNAT or other reserved
 * address is never a real viewer (CloudFront only sees public peers), so it is an internal hop and
 * is not accepted as the client: keying on it would give every request a hop's address.
 */

/** XFF position from the end that holds the client address when the viewer header is absent. */
export const XFF_FROM_END = 4;

/** Strip ports/brackets and IPv4-mapped IPv6 prefixes; returns undefined for anything that isn't an IP. */
export function normalizeIp(value: string | undefined | null): string | undefined {
  if (!value) return undefined;
  let v = value.trim();
  if (v.startsWith('[')) {
    // "[2001:db8::1]:443"
    const end = v.indexOf(']');
    v = end > 0 ? v.slice(1, end) : v;
  } else {
    // "203.0.113.7:51234"
    const colon = v.lastIndexOf(':');
    if (colon > 0 && net.isIPv4(v.slice(0, colon))) v = v.slice(0, colon);
  }
  if (v.toLowerCase().startsWith('::ffff:') && net.isIPv4(v.slice(7))) v = v.slice(7);
  return net.isIP(v) ? v : undefined;
}

/** Expand a valid IPv6 address into its 8 hextets (numbers). */
function ipv6Hextets(ip: string): number[] {
  // Embedded IPv4 tail (::ffff:1.2.3.4 is handled by normalizeIp; other forms are converted here).
  let text = ip.toLowerCase();
  const zone = text.indexOf('%');
  if (zone >= 0) text = text.slice(0, zone);
  const tail = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (tail) {
    const o = tail[1].split('.').map(Number);
    text =
      text.slice(0, -tail[1].length) +
      ((o[0] << 8) | o[1]).toString(16) +
      ':' +
      ((o[2] << 8) | o[3]).toString(16);
  }
  const [head, rest] = text.split('::');
  const h = head ? head.split(':') : [];
  const r = rest === undefined ? [] : rest ? rest.split(':') : [];
  const missing = 8 - h.length - r.length;
  const all = rest === undefined ? h : [...h, ...Array(missing).fill('0'), ...r];
  return all.map((x) => parseInt(x || '0', 16));
}

/**
 * The quota identity of an address: an IPv4 address as is, an IPv6 address reduced to its /64
 * (a single subscriber normally owns a whole /64, so rotating inside it must not reset the quota).
 */
export function quotaIdentity(ip: string): string {
  if (net.isIPv4(ip)) return ip;
  const hextets = ipv6Hextets(ip).slice(0, 4);
  return hextets.map((x) => x.toString(16)).join(':') + '::/64';
}

/**
 * `CloudFront-Viewer-Address` is "<address>:<port>" and an IPv6 address is NOT bracketed
 * ("2001:db8:85a3::8a2e:370:7334:60776"). A trailing ":port" is stripped first, and kept stripped
 * only if what remains is an IP address; otherwise (a bracketed or port-less value) the usual
 * normalisation applies.
 */
export function parseViewerAddress(value: string | undefined | null): string | undefined {
  if (!value) return undefined;
  const v = value.trim();
  const m = /^(.*):(\d{1,5})$/.exec(v);
  if (m && net.isIP(m[1])) return normalizeIp(m[1]);
  return normalizeIp(v);
}

/**
 * The address used for the narrower "wide" bucket: the IPv4 /24 or the IPv6 /48 of the client.
 * Returned as a labelled prefix string, which is hashed before use.
 */
export function wideIdentity(ip: string): string {
  if (net.isIPv4(ip)) return `v4/24:${ip.split('.').slice(0, 3).join('.')}`;
  return `v6/48:${ipv6Hextets(ip)
    .slice(0, 3)
    .map((x) => x.toString(16))
    .join(':')}`;
}

function firstHeader(headers: Headers, name: string): string | undefined {
  const v = headers.get(name);
  return v === null ? undefined : v;
}

/** A public address: the only kind CloudFront can see as a viewer. */
function isPublicAddress(ip: string): boolean {
  return !isBlockedIp(ip);
}

/** Which header the client address came from (logged, never the address itself). */
export type ClientAddressSource = 'viewer' | 'xff';

/**
 * Resolve the client address for a request and say where it came from. Undefined when nothing
 * trustworthy is there. The address is already normalised (no port).
 */
export function resolveClientAddress(
  headers: Headers,
): { ip: string; source: ClientAddressSource } | undefined {
  const viewer = parseViewerAddress(firstHeader(headers, 'cloudfront-viewer-address'));
  if (viewer && isPublicAddress(viewer)) return { ip: viewer, source: 'viewer' };

  const xff = firstHeader(headers, 'x-forwarded-for');
  if (!xff) return undefined;
  const hops = xff.split(',');
  if (hops.length < XFF_FROM_END) return undefined;
  const ip = normalizeIp(hops[hops.length - XFF_FROM_END]);
  return ip && isPublicAddress(ip) ? { ip, source: 'xff' } : undefined;
}

/**
 * Resolve the client address for a request. Returns undefined when nothing trustworthy is there.
 * The result is already normalised (no port); use quotaIdentity() for the quota bucket key.
 */
export function resolveClientIp(headers: Headers): string | undefined {
  return resolveClientAddress(headers)?.ip;
}

/** Number of X-Forwarded-For entries (logged as the shape of the proxy chain; never the values). */
export function forwardedHopCount(headers: Headers): number {
  const xff = firstHeader(headers, 'x-forwarded-for');
  return xff ? xff.split(',').length : 0;
}

/** Quota bucket identity for a request, or undefined when no client address can be resolved. */
export function clientQuotaKey(headers: Headers): string | undefined {
  const ip = resolveClientIp(headers);
  return ip ? quotaIdentity(ip) : undefined;
}
