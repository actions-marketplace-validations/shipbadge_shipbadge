import 'server-only';
import dns from 'node:dns/promises';
import net from 'node:net';
import { isDenylistedHost } from './denylist';

/** User-facing message for a hostname that does not resolve (API code DNS_NOT_FOUND). */
export const DNS_NOT_FOUND_MESSAGE =
  "We couldn't find that domain. Check the spelling and try again.";

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
]);

/** RFC1918, loopback, link-local, CGNAT, metadata-ish, unspecified */
export function isBlockedIp(ip: string): boolean {
  const kind = net.isIP(ip);
  if (kind === 0) return true;

  if (kind === 4) {
    const parts = ip.split('.').map((p) => parseInt(p, 10));
    const [a, b] = parts;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  // IPv6
  const groups = ipv6Groups(ip);
  if (!groups) return true; // unparseable: refuse
  return isBlockedIpv6(groups);
}

/** The 8 16-bit groups of a valid IPv6 address (any notation), or null. */
export function ipv6Groups(ip: string): number[] | null {
  if (net.isIP(ip) !== 6) return null;
  let text = ip.toLowerCase();
  const zone = text.indexOf('%');
  if (zone >= 0) text = text.slice(0, zone);
  const dotted = text.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (dotted) {
    const o = dotted.slice(1, 5).map(Number);
    text =
      text.slice(0, dotted.index) +
      ((o[0] << 8) | o[1]).toString(16) +
      ':' +
      ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 1 && fill !== 0) || fill < 0) return null;
  const all = halves.length === 1 ? head : [...head, ...Array<string>(fill).fill('0'), ...tail];
  const groups = all.map((h) => parseInt(h, 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff)
    ? groups
    : null;
}

/** Prefix matching on the 8 groups: does `g` fall inside `prefix`/`bits`? */
function inPrefix(g: number[], prefix: number[], bits: number): boolean {
  for (let i = 0; i < 8 && bits > 0; i++, bits -= 16) {
    const take = Math.min(16, bits);
    const mask = (0xffff << (16 - take)) & 0xffff;
    if ((g[i] & mask) !== (prefix[i] & mask)) return false;
  }
  return true;
}

function isBlockedIpv6(g: number[]): boolean {
  // ::/96: unspecified, loopback and the deprecated IPv4-compatible form (::a.b.c.d)
  if (inPrefix(g, [0, 0, 0, 0, 0, 0, 0, 0], 96)) return true;
  // ::ffff:0:0/96 IPv4-mapped (dotted or hex form): judge the embedded IPv4 address
  if (inPrefix(g, [0, 0, 0, 0, 0, 0xffff, 0, 0], 96)) {
    return isBlockedIp(`${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`);
  }
  if (inPrefix(g, [0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96)) return true; // NAT64 64:ff9b::/96
  if (inPrefix(g, [0xfe80, 0, 0, 0, 0, 0, 0, 0], 10)) return true; // link-local fe80::/10
  if (inPrefix(g, [0xfec0, 0, 0, 0, 0, 0, 0, 0], 10)) return true; // site-local fec0::/10 (deprecated)
  if (inPrefix(g, [0xfc00, 0, 0, 0, 0, 0, 0, 0], 7)) return true; // unique local fc00::/7
  if (inPrefix(g, [0xff00, 0, 0, 0, 0, 0, 0, 0], 8)) return true; // multicast ff00::/8
  return false;
}

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

/**
 * The hostname does not resolve (NXDOMAIN, no addresses, resolver failure). Not a security block,
 * so routes report it as DNS_NOT_FOUND. It extends SsrfBlockedError so every existing "target not
 * allowed, stop here" path (redirect checks, robots, TLS probe) keeps treating it as a hard stop.
 */
export class DnsNotFoundError extends SsrfBlockedError {
  constructor(message = DNS_NOT_FOUND_MESSAGE) {
    super(message);
    this.name = 'DnsNotFoundError';
  }
}

/**
 * The target's owner opted out (SCANNER_DENYLIST). Extends SsrfBlockedError so every "stop here"
 * path (redirect hops, robots, TLS probe) treats it as a hard stop; routes report it as a 403.
 */
export class TargetDenylistedError extends SsrfBlockedError {
  constructor(message = 'This domain is not available for scanning.') {
    super(message);
    this.name = 'TargetDenylistedError';
  }
}

function normalizeHostname(hostname: string): string {
  return hostname.replace(/\.$/, '').toLowerCase();
}

export function assertPublicHttpUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new SsrfBlockedError('Invalid URL');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfBlockedError('Only http and https URLs are allowed');
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('URLs with credentials are not allowed');
  }

  const host = normalizeHostname(parsed.hostname);
  if (isDenylistedHost(host)) {
    throw new TargetDenylistedError();
  }
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith('.localhost')) {
    throw new SsrfBlockedError('Target hostname is not allowed');
  }
  // IPv6 literals ([::1], [::ffff:7f00:1], ...) are never resolved or scanned: block them here so
  // they stay SSRF_BLOCKED instead of falling through to a DNS lookup that fails as "not found".
  if (host.startsWith('[')) {
    throw new SsrfBlockedError('Target IP is not allowed');
  }

  // Literal IP in URL
  if (net.isIP(host)) {
    if (isBlockedIp(host)) {
      throw new SsrfBlockedError('Target IP is not allowed');
    }
  }

  return parsed;
}

export async function resolveAndAssertPublic(hostname: string): Promise<void> {
  await resolvePublicAddresses(hostname);
}

/**
 * Resolve a hostname and return its addresses, throwing if ANY of them is blocked.
 * Callers that open raw sockets should connect to one of the returned addresses
 * (not re-resolve the hostname) so a DNS rebind can't swap in an internal IP.
 */
export async function resolvePublicAddresses(
  hostname: string,
): Promise<{ address: string; family: number }[]> {
  const host = normalizeHostname(hostname);
  if (net.isIP(host)) {
    if (isBlockedIp(host)) throw new SsrfBlockedError('Target IP is not allowed');
    return [{ address: host, family: net.isIP(host) }];
  }

  let records: { address: string; family: number }[];
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new DnsNotFoundError();
  }

  if (!records.length) {
    throw new DnsNotFoundError();
  }

  for (const rec of records) {
    if (isBlockedIp(rec.address)) {
      throw new SsrfBlockedError('Target resolves to a blocked address');
    }
  }
  return records;
}

export async function validateScanTarget(raw: string): Promise<URL> {
  const url = assertPublicHttpUrl(raw);
  await resolveAndAssertPublic(url.hostname);
  return url;
}
