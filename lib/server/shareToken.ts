import 'server-only';
import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Share tokens: a short-lived, signed handle the scan response carries so that POST /api/share can
 * tell a report this service produced from anything a client might invent. The token names the
 * cache key of the scanned site and the scan id of that report (never a report body); the report that gets shared is read
 * from the server's own cache. Format: `b64url(JSON{t,h,sid,m,exp}) . b64url(first 16 bytes of
 * HMAC-SHA256(key, payload))`, like the badge token.
 *
 * The key lives only in SHARE_HMAC_KEY and is read lazily: without it sharing is off and scans are
 * never affected.
 */

export const SHARE_TOKEN_TTL_SEC = 6 * 60 * 60;
const SIG_BYTES = 16;
export const MAX_SHARE_TOKEN_LENGTH = 400;
/** A hostname, or `host:http` for the plain-http example sites (the report cache key). */
const KEY_RE =
  /^(?=.{1,260}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:http)?$/;

export interface ShareClaims {
  /** Token type. A badge token has no `t`, so it can never pass as a share token. */
  t: 'share';
  /** Report cache key of the scanned site. */
  h: string;
  /** The scan the token was made for (the report's meta.scanId). */
  sid: string;
  /** Scan mode of that report. */
  m: 'quick' | 'deep';
  /** Expiry, unix seconds. */
  exp: number;
}

/** A scan id as the engine makes it (a UUID); anything else is not bound to. */
const SCAN_ID_RE = /^[A-Za-z0-9-]{8,64}$/;

/** The key, or undefined when it is missing or too weak (sharing off). */
export function getShareKey(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const key = env.SHARE_HMAC_KEY;
  return typeof key === 'string' && key.length >= 48 ? key : undefined;
}

const b64url = (buf: Buffer) => buf.toString('base64url');
const sign = (key: string, payload: string) =>
  createHmac('sha256', key).update(payload).digest().subarray(0, SIG_BYTES);

/** A token for a cached site report, or null when sharing is off or the key is not a valid host. */
export function mintShareToken(
  cacheKey: string,
  scanId: unknown,
  mode: 'quick' | 'deep' = 'quick',
  nowMs: number = Date.now(),
  key: string | undefined = getShareKey(),
): string | null {
  if (!key) return null;
  const h = cacheKey.toLowerCase();
  if (!KEY_RE.test(h) || typeof scanId !== 'string' || !SCAN_ID_RE.test(scanId)) return null;
  const exp = Math.floor(nowMs / 1000) + SHARE_TOKEN_TTL_SEC;
  const claims: ShareClaims = { t: 'share', h, sid: scanId, m: mode, exp };
  const payload = b64url(Buffer.from(JSON.stringify(claims)));
  const token = `${payload}.${b64url(sign(key, payload))}`;
  return token.length > MAX_SHARE_TOKEN_LENGTH ? null : token;
}

export type ShareVerdict =
  | { ok: true; claims: ShareClaims }
  | { ok: false; reason: 'off' | 'malformed' | 'bad_signature' | 'expired' };

/** Check signature (timing-safe) and expiry. Never throws. */
export function verifyShareToken(
  token: unknown,
  nowMs: number = Date.now(),
  key: string | undefined = getShareKey(),
): ShareVerdict {
  if (!key) return { ok: false, reason: 'off' };
  if (typeof token !== 'string' || token.length > MAX_SHARE_TOKEN_LENGTH) {
    return { ok: false, reason: 'malformed' };
  }
  const parts = token.split('.');
  if (
    parts.length !== 2 ||
    !/^[A-Za-z0-9_-]+$/.test(parts[0]) ||
    !/^[A-Za-z0-9_-]+$/.test(parts[1])
  ) {
    return { ok: false, reason: 'malformed' };
  }
  const [payload, sig] = parts;
  const given = Buffer.from(sig, 'base64url');
  const expected = sign(key, payload);
  if (
    given.toString('base64url') !== sig ||
    given.length !== expected.length ||
    !timingSafeEqual(given, expected)
  ) {
    return { ok: false, reason: 'bad_signature' };
  }
  let claims: unknown;
  try {
    claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  const c = claims as Partial<ShareClaims> | null;
  if (
    !c ||
    c.t !== 'share' ||
    typeof c.h !== 'string' ||
    !KEY_RE.test(c.h) ||
    typeof c.sid !== 'string' ||
    !SCAN_ID_RE.test(c.sid) ||
    (c.m !== 'quick' && c.m !== 'deep') ||
    !Number.isInteger(c.exp)
  ) {
    return { ok: false, reason: 'malformed' };
  }
  if ((c.exp as number) * 1000 <= nowMs) return { ok: false, reason: 'expired' };
  return { ok: true, claims: { t: 'share', h: c.h, sid: c.sid, m: c.m, exp: c.exp as number } };
}
