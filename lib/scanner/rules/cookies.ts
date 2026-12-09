import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';

/** Rule ids and severities, exported so the methodology page and the tests read the same values. */
export const COOKIE_RULES = {
  session: { ruleId: 'cookies.session_flags', severity: 'medium' },
  other: { ruleId: 'cookies.flags', severity: 'low' },
} as const;

/** Most Set-Cookie headers read, and the longest one parsed. */
const MAX_COOKIES = 40;
const MAX_COOKIE_CHARS = 4_096;
const MAX_NAMES_SHOWN = 6;

/** Name fragments that mark a cookie as holding a login or session (matched on a lower-cased name). */
const SESSION_FRAGMENTS = ['session', 'sessid', 'token', 'jwt', 'login', 'passwd', 'credential'];
const SESSION_WORD_RE = /(?:^|[^a-z0-9])(?:sid|sess|auth|authn|sso|jsessionid)(?:$|[^a-z0-9])/;

/** Whether a cookie name looks like it carries a session or credential (never inspects values). */
export function isSessionLikeCookie(name: string): boolean {
  const n = name
    .toLowerCase()
    .replace(/^__(?:host|secure)-/, '')
    .slice(0, 128);
  if (SESSION_FRAGMENTS.some((f) => n.includes(f))) return true;
  if (n.startsWith('auth') && !n.startsWith('author')) return true;
  return SESSION_WORD_RE.test(n);
}

interface ParsedCookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none' | null;
}

/** Parse one Set-Cookie header. The value is dropped immediately and never stored or reported. */
function parseSetCookie(header: string): ParsedCookie | null {
  const parts = header.slice(0, MAX_COOKIE_CHARS).split(';');
  const first = parts[0] ?? '';
  const eq = first.indexOf('=');
  const name = (eq === -1 ? first : first.slice(0, eq)).trim().slice(0, 128);
  if (!name || /[\s"(),/:;<=>?@[\\\]{}]/.test(name)) return null;
  let secure = false;
  let httpOnly = false;
  let sameSite: ParsedCookie['sameSite'] = null;
  for (const raw of parts.slice(1, 30)) {
    const attr = raw.trim();
    const [k, v = ''] = attr.split('=', 2);
    const key = k.trim().toLowerCase();
    if (key === 'secure') secure = true;
    else if (key === 'httponly') httpOnly = true;
    else if (key === 'samesite') {
      const val = v.trim().toLowerCase();
      sameSite = val === 'strict' || val === 'lax' || val === 'none' ? val : null;
    }
  }
  return { name, secure, httpOnly, sameSite };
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
 * legitimately read many other cookies); `SameSite` is expected on every cookie (browsers default
 * to Lax, but an explicit value avoids relying on that and `None` needs `Secure`).
 */
export function analyzeCookies(headers: Headers, pageUrl: string, isHttps: boolean): ScanFinding[] {
  const session: string[] = [];
  const other: string[] = [];
  const seen = new Set<string>();
  for (const header of setCookieHeaders(headers).slice(0, MAX_COOKIES)) {
    const c = parseSetCookie(header);
    if (!c || seen.has(c.name)) continue;
    seen.add(c.name);
    const sessionLike = isSessionLikeCookie(c.name);
    const missing: string[] = [];
    if (isHttps && !c.secure) missing.push('Secure');
    if (sessionLike && !c.httpOnly) missing.push('HttpOnly');
    if (c.sameSite === null) missing.push('SameSite');
    if (isHttps && c.sameSite === 'none' && !c.secure && !missing.includes('Secure')) {
      missing.push('Secure');
    }
    if (missing.length === 0) continue;
    (sessionLike ? session : other).push(`${c.name} (no ${missing.join(', ')})`);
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
    'Set Secure; HttpOnly; SameSite=Lax (or Strict) on every session cookie. Most frameworks have a cookie option for each, for example `secure: true, httpOnly: true, sameSite: "lax"`.',
  );
  build(
    'other',
    other,
    'Cookies missing Secure or SameSite',
    'Cookies are set without the Secure flag on an HTTPS page, or without an explicit SameSite attribute.',
    'Add Secure and an explicit SameSite (Lax unless you need cross-site use) to each cookie; use SameSite=None only together with Secure.',
  );
  return findings;
}
