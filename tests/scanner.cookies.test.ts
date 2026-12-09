import { describe, expect, it } from 'vitest';
import { analyzeCookies, isSessionLikeCookie } from '../lib/scanner/rules/cookies';

const URL_ = 'https://app.test/';
function headers(...cookies: string[]): Headers {
  const h = new Headers();
  for (const c of cookies) h.append('set-cookie', c);
  return h;
}

describe('isSessionLikeCookie', () => {
  it.each([
    'sid',
    'connect.sid',
    'PHPSESSID',
    'JSESSIONID',
    'session',
    'my_session_id',
    'access_token',
    'auth',
    'auth_token',
    '__Host-next-auth.session-token',
    '__Secure-jwt',
    'sb-access-token',
    'login_state',
  ])('%s is session-like', (n) => expect(isSessionLikeCookie(n)).toBe(true));
  it.each(['theme', 'lang', '_ga', 'consent', 'author_pref', 'inside', 'cart', 'residence'])(
    '%s is not',
    (n) => expect(isSessionLikeCookie(n)).toBe(false),
  );
});

describe('analyzeCookies', () => {
  it('no cookies, no findings', () => {
    expect(analyzeCookies(new Headers(), URL_, true)).toEqual([]);
  });

  it('a fully flagged session cookie is clean', () => {
    expect(
      analyzeCookies(headers('sid=x; Path=/; Secure; HttpOnly; SameSite=Lax'), URL_, true),
    ).toEqual([]);
  });

  it('session cookie missing Secure, HttpOnly and SameSite: one medium finding, names only', () => {
    const f = analyzeCookies(headers('session=topsecretvalue; Path=/'), URL_, true);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'medium', ruleId: 'cookies.session_flags' });
    expect(f[0].evidence).toContain('session (no Secure, HttpOnly, SameSite)');
    expect(JSON.stringify(f)).not.toContain('topsecretvalue');
  });

  it('non-session cookie missing flags is low and does not need HttpOnly', () => {
    const f = analyzeCookies(headers('theme=dark; Secure; SameSite=Lax', 'lang=en'), URL_, true);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'low', ruleId: 'cookies.flags' });
    expect(f[0].evidence).toContain('lang (no Secure, SameSite)');
    expect(f[0].evidence).not.toContain('theme');
    expect(f[0].evidence).not.toContain('HttpOnly');
  });

  it('splits session (medium) and other (low) into two findings', () => {
    const f = analyzeCookies(headers('token=a', 'pref=b'), URL_, true);
    expect(f.map((x) => x.severity).sort()).toEqual(['low', 'medium']);
  });

  it('Secure is not required on a plain http page', () => {
    const f = analyzeCookies(headers('pref=b; SameSite=Lax'), 'http://app.test/', false);
    expect(f).toEqual([]);
  });

  it('SameSite=None without Secure is flagged', () => {
    const f = analyzeCookies(headers('pref=b; SameSite=None'), URL_, true);
    expect(f[0].evidence).toContain('pref (no Secure)');
  });

  it('attribute names are case-insensitive and an invalid SameSite counts as missing', () => {
    expect(analyzeCookies(headers('a=1; SECURE; samesite=STRICT'), URL_, true)).toEqual([]);
    expect(analyzeCookies(headers('a=1; Secure; SameSite=bogus'), URL_, true)).toHaveLength(1);
  });

  it('dedupes by name, caps the list and the number of cookies read', () => {
    const many = Array.from({ length: 200 }, (_, i) => `c${i}=1`);
    const f = analyzeCookies(headers(...many, 'c1=2'), URL_, true);
    expect(f).toHaveLength(1);
    expect(f[0].evidence).toMatch(/40 cookies/);
    expect(f[0].evidence).toMatch(/\+34 more/);
  });

  it('ignores malformed cookies and huge headers without hanging', () => {
    const t0 = Date.now();
    const f = analyzeCookies(
      headers('=novalue', 'bad name=1', `x=${'a'.repeat(100_000)}; ${'Secure;'.repeat(5000)}`),
      URL_,
      true,
    );
    expect(Date.now() - t0).toBeLessThan(200);
    expect(f.every((x) => !x.evidence.includes('bad name'))).toBe(true);
  });
});
