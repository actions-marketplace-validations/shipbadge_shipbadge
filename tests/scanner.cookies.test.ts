import { describe, expect, it } from 'vitest';
import { analyzeCookies, isCsrfCookie, isSessionLikeCookie } from '../lib/scanner/rules/cookies';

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
    'remember_me',
    'id_token',
    'refresh_token',
    'laravel_session',
    'ASP.NET_SessionId',
    '__Host-anything',
    '__Secure-anything',
    '.AspNetCore.CookiesC1',
  ])('%s is session-like', (n) => expect(isSessionLikeCookie(n)).toBe(true));
  it.each([
    'theme',
    'lang',
    '_ga',
    'consent',
    'author_pref',
    'inside',
    'cart',
    'residence',
    'consent_token',
    'tokenizer_pref',
    'login_hint',
    'loginRedirect',
    'token',
    'login',
  ])('%s is not', (n) => expect(isSessionLikeCookie(n)).toBe(false));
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
    const f = analyzeCookies(headers('session=a', 'pref=b'), URL_, true);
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

  describe('CSRF / XSRF token cookies', () => {
    const csrfNames = [
      'XSRF-TOKEN',
      'csrftoken',
      'csrf_token',
      'next-auth.csrf-token',
      '__Host-next-auth.csrf-token',
      '_csrf',
      'MyXsrfCookie',
    ];
    it.each(csrfNames)('%s is a CSRF cookie and never session-like', (n) => {
      expect(isCsrfCookie(n)).toBe(true);
      expect(isSessionLikeCookie(n)).toBe(false);
    });

    it.each(csrfNames)(
      '%s is never told to add HttpOnly, but still needs Secure and SameSite',
      (n) => {
        const f = analyzeCookies(headers(`${n}=x; Path=/`), URL_, true);
        expect(f).toHaveLength(1);
        expect(f[0].ruleId).toBe('cookies.flags');
        expect(f[0].evidence).toContain(`${n} (no Secure, SameSite)`);
        expect(f[0].evidence).not.toContain('HttpOnly');
      },
    );

    it('a CSRF cookie with Secure and SameSite and no HttpOnly is clean', () => {
      expect(
        analyzeCookies(headers('XSRF-TOKEN=x; Path=/; Secure; SameSite=Lax'), URL_, true),
      ).toEqual([]);
    });

    it('remediation says to keep CSRF cookies readable and set Secure and SameSite', () => {
      const f = analyzeCookies(headers('session=a', 'pref=b'), URL_, true);
      expect(f).toHaveLength(2);
      for (const x of f) {
        expect(x.remediation).toMatch(/CSRF\/XSRF token cookies readable/);
        expect(x.remediation).toMatch(/Secure and SameSite/);
      }
    });

    it('the AI fix prompt carries that remediation', () => {
      const [f] = analyzeCookies(headers('session=a'), URL_, true);
      expect(f.remediation).toContain('do not set HttpOnly on them');
    });
  });

  describe('deletion cookies', () => {
    it.each([
      'session=; Max-Age=0; Path=/',
      'session=x; Max-Age=-1',
      'session=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/',
      'session=deleted; Path=/',
      'session=DELETED',
    ])('%s is ignored', (c) => {
      expect(analyzeCookies(headers(c), URL_, true)).toEqual([]);
    });

    it('a live cookie with a future Expires and a positive Max-Age is still checked', () => {
      const future = new Date(Date.now() + 86_400_000).toUTCString();
      expect(analyzeCookies(headers(`session=x; Expires=${future}`), URL_, true)).toHaveLength(1);
      expect(analyzeCookies(headers('session=x; Max-Age=3600'), URL_, true)).toHaveLength(1);
    });

    it('a deletion header does not hide a later live cookie of the same name', () => {
      const f = analyzeCookies(headers('session=; Max-Age=0', 'session=live'), URL_, true);
      expect(f).toHaveLength(1);
      expect(f[0].evidence).toContain('session (no Secure, HttpOnly, SameSite)');
    });
  });

  describe('long values and chunked cookies', () => {
    it('a value longer than the old whole-header cap does not hide the attributes', () => {
      const big = 'a'.repeat(6_000);
      expect(
        analyzeCookies(
          headers(`session=${big}; Path=/; Secure; HttpOnly; SameSite=Lax`),
          URL_,
          true,
        ),
      ).toEqual([]);
      const f = analyzeCookies(headers(`session=${big}; Path=/; Secure`), URL_, true);
      expect(f[0].evidence).toContain('session (no HttpOnly, SameSite)');
    });

    it('ASP.NET chunked auth cookies are read per chunk and reported once under the base name', () => {
      const chunk = 'x'.repeat(4_000);
      const chunks = [1, 2, 3, 4].map((n) => `.AspNetCore.CookiesC${n}=${chunk}; path=/; secure`);
      const f = analyzeCookies(
        headers(`.AspNetCore.Cookies=${chunk}; path=/; secure`, ...chunks),
        URL_,
        true,
      );
      expect(f).toHaveLength(1);
      expect(f[0].ruleId).toBe('cookies.session_flags');
      expect(f[0].evidence).toContain('.AspNetCore.Cookies (no HttpOnly, SameSite)');
      expect(f[0].evidence).toMatch(/1 cookie set/);
      expect(f[0].evidence).not.toContain('xxxx');
    });

    it('fully flagged chunks are clean', () => {
      const chunk = 'x'.repeat(4_000);
      const c = (n: number) =>
        `.AspNetCore.CookiesC${n}=${chunk}; path=/; secure; httponly; samesite=lax`;
      expect(analyzeCookies(headers(c(1), c(2), c(3)), URL_, true)).toEqual([]);
    });
  });
});
