import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  getShareKey,
  MAX_SHARE_TOKEN_LENGTH,
  mintShareToken,
  SHARE_TOKEN_TTL_SEC,
  verifyShareToken,
} from '../lib/server/shareToken';

// Generated at runtime: no key-shaped literal in the repository.
const KEY = randomBytes(48).toString('base64url');
const OTHER = randomBytes(48).toString('base64url');
const NOW = 1_800_000_000_000;

describe('share token', () => {
  it('round-trips the cache key and expires after its lifetime', () => {
    const t = mintShareToken('Example.com', NOW, KEY)!;
    const ok = verifyShareToken(t, NOW + 1000, KEY);
    expect(ok).toEqual({
      ok: true,
      claims: { h: 'example.com', exp: Math.floor(NOW / 1000) + SHARE_TOKEN_TTL_SEC },
    });
    expect(verifyShareToken(t, NOW + (SHARE_TOKEN_TTL_SEC + 1) * 1000, KEY)).toEqual({
      ok: false,
      reason: 'expired',
    });
  });

  it('carries the http example cache key, and nothing but a host', () => {
    expect(mintShareToken('http.badssl.com:http', NOW, KEY)).not.toBeNull();
    for (const bad of ['', 'a/b', 'a b', 'https://x.test/', 'x.test:8080', 'x@y.test', '-x.test'])
      expect(mintShareToken(bad, NOW, KEY)).toBeNull();
  });

  it('is off without a strong key: nothing is minted and nothing verifies', () => {
    expect(
      getShareKey({ SHARE_HMAC_KEY: 'short' } as unknown as NodeJS.ProcessEnv),
    ).toBeUndefined();
    expect(getShareKey({} as unknown as NodeJS.ProcessEnv)).toBeUndefined();
    expect(mintShareToken('x.test', NOW, undefined)).toBeNull();
    const t = mintShareToken('x.test', NOW, KEY)!;
    expect(verifyShareToken(t, NOW, undefined)).toEqual({ ok: false, reason: 'off' });
  });

  it('rejects a token signed with another key, a changed payload or a changed signature', () => {
    const t = mintShareToken('x.test', NOW, KEY)!;
    expect(verifyShareToken(t, NOW, OTHER)).toMatchObject({ ok: false, reason: 'bad_signature' });
    const [payload, sig] = t.split('.');
    const forged = Buffer.from(
      JSON.stringify({ h: 'victim.test', exp: Math.floor(NOW / 1000) + 99999 }),
    ).toString('base64url');
    expect(verifyShareToken(`${forged}.${sig}`, NOW, KEY)).toMatchObject({
      ok: false,
      reason: 'bad_signature',
    });
    const flipped = sig.slice(0, -2) + (sig.endsWith('AA') ? 'BB' : 'AA');
    expect(verifyShareToken(`${payload}.${flipped}`, NOW, KEY).ok).toBe(false);
  });

  it('rejects anything that is not a well-formed token', () => {
    for (const bad of [
      undefined,
      null,
      42,
      {},
      '',
      'abc',
      'a.b.c',
      'a b.c',
      'x'.repeat(MAX_SHARE_TOKEN_LENGTH + 1),
    ])
      expect(verifyShareToken(bad, NOW, KEY).ok).toBe(false);
    // a badge-shaped token (other claims) is not a share token even with a valid signature
    const payload = Buffer.from(JSON.stringify({ h: 'x.test', s: 90, a: 90 })).toString(
      'base64url',
    );
    expect(verifyShareToken(`${payload}.AAAAAAAAAAAAAAAAAAAAAA`, NOW, KEY).ok).toBe(false);
  });
});
