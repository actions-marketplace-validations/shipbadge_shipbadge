import 'server-only';
import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Stateless badge tokens: `b64url(JSON{h,s,a,exp}) . b64url(first 16 bytes of HMAC-SHA256(key, payload))`.
 * Nothing is stored and no database is read when a badge is viewed. Whoever holds the key can
 * mint a token, so the key lives only in the BADGE_HMAC_KEY secret and is read lazily: without it
 * badges are simply off and scans are never affected.
 */

export { BADGE_MIN_SCORE } from '../badge/eligibility';
import { BADGE_MIN_SCORE } from '../badge/eligibility';
export const BADGE_TTL_SEC = 30 * 24 * 60 * 60;
const SIG_BYTES = 16;
/** Longest token verify accepts; mint refuses to issue anything longer (a 253-character host fits). */
export const MAX_TOKEN_LENGTH = 600;
const HOST_RE = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

export interface BadgeClaims {
  /** Host that was scanned. */
  h: string;
  /** Security score. */
  s: number;
  /** AI-readiness score. */
  a: number;
  /** Expiry, unix seconds. */
  exp: number;
}

/** The key, or undefined when it is missing or too weak (badges off). */
export function getBadgeKey(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const key = env.BADGE_HMAC_KEY;
  return typeof key === 'string' && key.length >= 48 ? key : undefined;
}

const b64url = (buf: Buffer) => buf.toString('base64url');
const sign = (key: string, payload: string) =>
  createHmac('sha256', key).update(payload).digest().subarray(0, SIG_BYTES);

/**
 * A token when the site earned the badge (both scores at least 80) and the key is configured;
 * null otherwise.
 */
export function mintBadgeToken(
  host: string,
  securityScore: number,
  aiScore: number,
  nowMs: number = Date.now(),
  key: string | undefined = getBadgeKey(),
): { token: string; expiresAt: string } | null {
  if (!key) return null;
  if (!(securityScore >= BADGE_MIN_SCORE && aiScore >= BADGE_MIN_SCORE)) return null;
  const h = host.toLowerCase();
  if (!HOST_RE.test(h)) return null;
  const exp = Math.floor(nowMs / 1000) + BADGE_TTL_SEC;
  const claims: BadgeClaims = { h, s: Math.round(securityScore), a: Math.round(aiScore), exp };
  const payload = b64url(Buffer.from(JSON.stringify(claims)));
  const token = `${payload}.${b64url(sign(key, payload))}`;
  // Never promise a badge that would not verify.
  if (token.length > MAX_TOKEN_LENGTH) return null;
  return {
    token,
    expiresAt: new Date(exp * 1000).toISOString(),
  };
}

export type BadgeVerdict =
  | { ok: true; claims: BadgeClaims }
  | { ok: false; reason: 'off' | 'malformed' | 'bad_signature' | 'expired' };

/** Check signature (timing-safe) and expiry. Never throws. */
export function verifyBadgeToken(
  token: string,
  nowMs: number = Date.now(),
  key: string | undefined = getBadgeKey(),
): BadgeVerdict {
  if (!key) return { ok: false, reason: 'off' };
  if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) {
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
  // Canonical form only: re-encoding must give back the same text, so one badge has one URL.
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
  const c = claims as Partial<BadgeClaims> | null;
  const score = (v: unknown): v is number =>
    Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 100;
  if (
    !c ||
    typeof c.h !== 'string' ||
    !HOST_RE.test(c.h) ||
    !score(c.s) ||
    !score(c.a) ||
    !Number.isInteger(c.exp)
  ) {
    return { ok: false, reason: 'malformed' };
  }
  if ((c.exp as number) * 1000 <= nowMs) return { ok: false, reason: 'expired' };
  return { ok: true, claims: { h: c.h, s: c.s, a: c.a, exp: c.exp as number } };
}
