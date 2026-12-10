import { createHmac, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  getShareKey,
  MAX_SHARE_TOKEN_LENGTH,
  mintShareToken,
  SHARE_TOKEN_TTL_SEC,
  verifyShareToken,
} from '../lib/server/shareToken';
import { mintBadgeToken, verifyBadgeToken } from '../lib/server/badge';

// Generated at runtime: no key-shaped literal in the repository.
const KEY = randomBytes(48).toString('base64url');
const OTHER = randomBytes(48).toString('base64url');
const NOW = 1_800_000_000_000;
const SID = '6f1c2f1e-0a53-4a39-9a43-6a1b6f0d2c11';

describe('share token', () => {
  it('round-trips the cache key, scan id and mode, and expires after its lifetime', () => {
    const t = mintShareToken('Example.com', SID, 'quick', NOW, KEY)!;
    expect(verifyShareToken(t, NOW + 1000, KEY)).toEqual({
      ok: true,
      claims: {
        t: 'share',
        h: 'example.com',
        sid: SID,
        m: 'quick',
        exp: Math.floor(NOW / 1000) + SHARE_TOKEN_TTL_SEC,
      },
    });
    expect(verifyShareToken(t, NOW + (SHARE_TOKEN_TTL_SEC + 1) * 1000, KEY)).toEqual({
      ok: false,
      reason: 'expired',
    });
  });

  it('needs a scan id: no token for a report without one', () => {
    for (const bad of [undefined, null, '', 'short', 'has space in it', 42, 'x'.repeat(65)])
      expect(mintShareToken('x.test', bad, 'quick', NOW, KEY)).toBeNull();
  });

  it('carries the http example cache key, and nothing but a host', () => {
    expect(mintShareToken('http.badssl.com:http', SID, 'quick', NOW, KEY)).not.toBeNull();
    for (const bad of ['', 'a/b', 'a b', 'https://x.test/', 'x.test:8080', 'x@y.test', '-x.test'])
      expect(mintShareToken(bad, SID, 'quick', NOW, KEY)).toBeNull();
  });

  it('is off without a strong key: nothing is minted and nothing verifies', () => {
    expect(
      getShareKey({ SHARE_HMAC_KEY: 'short' } as unknown as NodeJS.ProcessEnv),
    ).toBeUndefined();
    expect(getShareKey({} as unknown as NodeJS.ProcessEnv)).toBeUndefined();
    expect(mintShareToken('x.test', SID, 'quick', NOW, undefined)).toBeNull();
    const t = mintShareToken('x.test', SID, 'quick', NOW, KEY)!;
    expect(verifyShareToken(t, NOW, undefined)).toEqual({ ok: false, reason: 'off' });
  });

  it('rejects a token signed with another key (a rotated key), a changed payload or signature', () => {
    const t = mintShareToken('x.test', SID, 'quick', NOW, KEY)!;
    expect(verifyShareToken(t, NOW, OTHER)).toMatchObject({ ok: false, reason: 'bad_signature' });
    const [payload, sig] = t.split('.');
    const forged = Buffer.from(
      JSON.stringify({
        t: 'share',
        h: 'victim.test',
        sid: SID,
        m: 'quick',
        exp: Math.floor(NOW / 1000) + 99999,
      }),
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
  });

  it('a badge token never verifies as a share token, and a share token never as a badge, even with the same key', () => {
    const badge = mintBadgeToken('x.test', 95, 95, NOW, KEY)!.token;
    expect(verifyShareToken(badge, NOW, KEY)).toMatchObject({ ok: false, reason: 'malformed' });
    const share = mintShareToken('x.test', SID, 'quick', NOW, KEY)!;
    expect(verifyBadgeToken(share, NOW, KEY).ok).toBe(false);
  });

  it('a validly signed payload with the wrong claims is refused', () => {
    // sign through the real minter's key by crafting payloads the same way the server would
    const sign = (claims: unknown) => {
      const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
      const sig = createHmac('sha256', KEY).update(payload).digest().subarray(0, 16);
      return `${payload}.${sig.toString('base64url')}`;
    };
    const exp = Math.floor(NOW / 1000) + 100;
    expect(verifyShareToken(sign({ h: 'x.test', sid: SID, m: 'quick', exp }), NOW, KEY).ok).toBe(
      false,
    );
    expect(
      verifyShareToken(sign({ t: 'badge', h: 'x.test', sid: SID, m: 'quick', exp }), NOW, KEY).ok,
    ).toBe(false);
    expect(verifyShareToken(sign({ t: 'share', h: 'x.test', m: 'quick', exp }), NOW, KEY).ok).toBe(
      false,
    );
    expect(
      verifyShareToken(sign({ t: 'share', h: 'x.test', sid: SID, m: 'zzz', exp }), NOW, KEY).ok,
    ).toBe(false);
    expect(
      verifyShareToken(sign({ t: 'share', h: 'x.test', sid: SID, m: 'quick', exp }), NOW, KEY).ok,
    ).toBe(true);
  });
});
