import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';

/** Rule ids and severities, exported so the methodology page and the tests read the same values. */
export const COOKIE_RULES = {
  session: { ruleId: 'cookies.session_flags', severity: 'medium' },
  other: { ruleId: 'cookies.flags', severity: 'low' },
} as const;

/** Most Set-Cookie headers read, the most of one header looked at, and per-part caps. */
const MAX_COOKIES = 40;
const MAX_HEADER_CHARS = 32_768;
const MAX_VALUE_CHARS = 64;
const MAX_ATTR_CHARS = 256;
const MAX_ATTRS = 30;
const MAX_NAMES_SHOWN = 6;

/**
 * Name forms that mark a cookie as holding a login or session (matched on a lower-cased name with
 * "-" read as "_"). A bare "token" or "login" is not enough: consent_token, tokenizer_pref and
 * login_hint are preferences, not sessions.
 */
const SESSION_FRAGMENTS = [
  'session',
  'sessid',
  'jwt',
  'access_token',
  'refresh_token',
  'id_token',
  'remember',
  'connect.sid',
  '.aspnetcore.cookies',
  '.aspnetcore.identity',
];
const SESSION_WORD_RE = /(?:^|[^a-z0-9])(?:sid|sess|auth|authn|sso|jsessionid)(?:$|[^a-z0-9])/;
const CSRF_RE = /csrf|xsrf/;

/**
 * CSRF / XSRF token cookies (XSRF-TOKEN, csrftoken, next-auth.csrf-token, _csrf, ...). A script
 * has to read these and send them back in a header, so they must NOT be HttpOnly.
 */
export function isCsrfCookie(name: string): boolean {
  return CSRF_RE.test(name.toLowerCase().slice(0, 128));
}

/** Whether a cookie name looks like it carries a session or credential (never inspects values). */
export function isSessionLikeCookie(name: string): boolean {
  if (isCsrfCookie(name)) return false;
  const raw = name.toLowerCase().slice(0, 128);
  if (/^__(?:host|secure)-/.test(raw)) return true;
  const n = raw.replace(/-/g, '_');
  if (SESSION_FRAGMENTS.some((f) => n.includes(f))) return true;
  if (n.startsWith('auth') && !n.startsWith('author')) return true;
  return SESSION_WORD_RE.test(n);
}

interface ParsedCookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none' | null;
  /** The browser is being told to delete this cookie. */
  deleted: boolean;
}

/**
 * Parse one Set-Cookie header. Each part is capped on its own: the value keeps only its first
 * characters (and is dropped immediately, never stored or reported), so a very long value (a big
 * JWT, one chunk of an ASP.NET chunked cookie) cannot push the attributes out of view.
 */
function parseSetCookie(header: string): ParsedCookie | null {
  const parts = header.slice(0, MAX_HEADER_CHARS).split(';', MAX_ATTRS + 1);
  const first = parts[0] ?? '';
  const eq = first.indexOf('=');
  const name = (eq === -1 ? first : first.slice(0, eq)).trim().slice(0, 128);
  if (!name || /[\s"(),/:;<=>?@[\\\]{}]/.test(name)) return null;
  const value = eq === -1 ? '' : first.slice(eq + 1, eq + 1 + MAX_VALUE_CHARS).trim();
  let secure = false;
  let httpOnly = false;
  let deleted = value.toLowerCase() === 'deleted';
  let sameSite: ParsedCookie['sameSite'] = null;
  for (const raw of parts.slice(1)) {
    const attr = raw.slice(0, MAX_ATTR_CHARS).trim();
    const at = attr.indexOf('=');
    const key = (at === -1 ? attr : attr.slice(0, at)).trim().toLowerCase();
    const v = at === -1 ? '' : attr.slice(at + 1).trim();
    if (key === 'secure') secure = true;
    else if (key === 'httponly') httpOnly = true;
    else if (key === 'samesite') {
      const val = v.toLowerCase();
      sameSite = val === 'strict' || val === 'lax' || val === 'none' ? val : null;
    } else if (key === 'max-age') {
      const n = Number.parseInt(v, 10);
      if (Number.isFinite(n) && n <= 0) deleted = true;
    } else if (key === 'expires') {
      const t = Date.parse(v);
      if (Number.isFinite(t) && t < Date.now()) deleted = true;
    }
  }
  return { name, secure, httpOnly, sameSite, deleted };
}

/** Chunks of one large cookie (.AspNetCore.CookiesC1, C2, ...) are reported once, under the base name. */
function displayName(name: string): string {
  const m = /^(\.AspNetCore\..+?)C\d{1,3}$/.exec(name);
  return m ? m[1] : name;
}

function setCookieHeaders(headers: Headers): string[] {
  const getter = (headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getter === 'function') return getter.call(headers);
  const joined = headers.get('set-cookie');
  return joined ? [joined] : [];
}

const names = (list: string[]) =>
  list.slice(0, MAX_NAMES_SHOWN).join(', ') +
  (list.length > MAX_NAMES_SHOWN ? `, +${list.length - MAX_NAMES_SHOWN} more` : '');

/**
 * Cookie attribute checks on the Set-Cookie headers of the page response that was already fetched
 * (no extra request). One finding per class, so a site with many cookies is not penalised per
 * cookie: session-like cookies (medium) and all other cookies (low). Evidence lists cookie NAMES
 * and the flags each lacks; values are never read into a finding.
 *
 * Flags: `Secure` is required on an https page; `HttpOnly` only for session-like names (scripts
 * legitimately read many other cookies, and CSRF/XSRF token cookies must stay readable); `SameSite` is expected on every cookie (browsers default
 * to Lax, but an explicit value avoids relying on that and `None` needs `Secure`). Cookies that are
 * being deleted (Max-Age=0, an Expires in the past, value "deleted") are ignored.
 */
export function analyzeCookies(headers: Headers, pageUrl: string, isHttps: boolean): ScanFinding[] {
  const session: string[] = [];
  const other: string[] = [];
  const seen = new Set<string>();
  for (const header of setCookieHeaders(headers).slice(0, MAX_COOKIES)) {
    const c = parseSetCookie(header);
    if (!c || c.deleted) continue; // a cookie being deleted carries no data to protect
    const shownName = displayName(c.name);
    if (seen.has(shownName)) continue;
    seen.add(shownName);
    const sessionLike = isSessionLikeCookie(c.name);
    const missing: string[] = [];
    if (isHttps && !c.secure) missing.push('Secure');
    if (sessionLike && !c.httpOnly) missing.push('HttpOnly');
    if (c.sameSite === null) missing.push('SameSite');
    if (isHttps && c.sameSite === 'none' && !c.secure && !missing.includes('Secure')) {
      missing.push('Secure');
    }
    if (missing.length === 0) continue;
    (sessionLike ? session : other).push(`${shownName} (no ${missing.join(', ')})`);
  }

  const findings: ScanFinding[] = [];
  const build = (
    kind: keyof typeof COOKIE_RULES,
    list: string[],
    title: string,
    description: string,
    remediation: string,
  ): void => {
    if (list.length === 0) return;
    findings.push({
      id: randomUUID(),
      severity: COOKIE_RULES[kind].severity,
      category: 'headers',
      ruleId: COOKIE_RULES[kind].ruleId,
      title,
      description,
      evidence: `${list.length} cookie${list.length === 1 ? '' : 's'} set by ${pageUrl}: ${names(list)}. Values are never read or reported.`,
      location: pageUrl,
      remediation,
    });
  };
  build(
    'session',
    session,
    'Session cookies missing security flags',
    'Cookies that look like login or session cookies are set without every protective flag. Without Secure they can travel over plain HTTP, without HttpOnly any script on the page (including an injected one) can read them, and without SameSite they depend on browser defaults for cross-site request protection.',
    'Set Secure; HttpOnly; SameSite=Lax (or Strict) on every session cookie. Most frameworks have a cookie option for each, for example `secure: true, httpOnly: true, sameSite: "lax"`. Keep CSRF/XSRF token cookies readable by scripts (do not set HttpOnly on them), but still set Secure and SameSite.',
  );
  build(
    'other',
    other,
    'Cookies missing Secure or SameSite',
    'Cookies are set without the Secure flag on an HTTPS page, or without an explicit SameSite attribute.',
    'Add Secure and an explicit SameSite (Lax unless you need cross-site use) to each cookie; use SameSite=None only together with Secure. Keep CSRF/XSRF token cookies readable by scripts (no HttpOnly): set Secure and SameSite on them.',
  );
  return findings;
}
