/**
 * Redact sensitive material for safe storage and API responses.
 * Never return more than a short preview with middle elision.
 */

const DEFAULT_VISIBLE_HEAD = 4;
const DEFAULT_VISIBLE_TAIL = 4;

export function redactSecret(
  value: string,
  visibleHead = DEFAULT_VISIBLE_HEAD,
  visibleTail = DEFAULT_VISIBLE_TAIL,
): string {
  const trimmed = value.trim();
  if (trimmed.length <= visibleHead + visibleTail + 3) {
    return '[REDACTED]';
  }
  const head = trimmed.slice(0, visibleHead);
  const tail = trimmed.slice(-visibleTail);
  return `${head}…${tail}`;
}

/** Longest input the sanitizer will look at. Keeps every regex below cheap even on hostile bodies. */
const SANITIZER_INPUT_CAP = 20_000;

/**
 * NAME=value / NAME: value where NAME looks like a credential: api_key, AWS_SECRET_ACCESS_KEY,
 * STRIPE_SECRET_KEY, DATABASE_PASSWORD, SENTRY_DSN, auth_token, ...
 */
const NAMED_SECRET_RE =
  /(\b[A-Za-z0-9_.-]{0,40}(?:key|secret|token|passw(?:or)?d|pwd|pass|credential|auth|dsn|private)[A-Za-z0-9_.-]{0,40}["']?\s*[=:]\s*["']?)([^\s"'&,;<>]{6,})/gi;

/** scheme://user:password@host (postgres, mysql, mongodb+srv, redis, amqp, https, ...). */
const URI_CREDENTIALS_RE =
  /\b([a-z][a-z0-9+.-]{1,20}:\/\/)([^\s:@\/"'<>]{1,100}):([^\s@\/"'<>]{1,200})@/gi;

/** Authorization: Bearer xxx / Basic xxx, or a bare "Bearer xxx". Must run before NAMED_SECRET_RE. */
const BEARER_RE = /\b(Bearer\s+[A-Za-z0-9._~+\/=-]{8,}|Basic\s+[A-Za-z0-9+\/=]{12,})/gi;

/** Well-known token formats, redacted wherever they appear. */
const KNOWN_TOKEN_RE = new RegExp(
  [
    'AKIA[0-9A-Z]{16}',
    '(?:sk|rk)_live_[0-9a-zA-Z]{16,}',
    'sk-(?:ant-|proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}',
    'gh[pousr]_[A-Za-z0-9]{36,}',
    'github_pat_[A-Za-z0-9_]{22,}',
    'sb_secret_[A-Za-z0-9_-]{16,}',
    'xox[abposr]-[A-Za-z0-9-]{20,255}',
    '(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,2048}\\.[A-Za-z0-9_-]{5,4096}\\.[A-Za-z0-9_-]{5,1024}',
  ].join('|'),
  'g',
);

/**
 * Strip secret literals from arbitrary text before using it as evidence.
 * Redacts credential-looking assignments, URI credentials, bearer tokens and well-known token formats.
 * Redaction runs on the full (bounded) input *before* truncating, so a secret can never be cut into
 * a shorter fragment that slips past a length-based pattern.
 */
export function sanitizeEvidenceText(text: string, maxLen = 500): string {
  let out = text.slice(0, SANITIZER_INPUT_CAP);
  // Order matters: "Authorization: Bearer xxx" must be handled before the generic NAME: value rule,
  // which would otherwise take the word "Bearer" as the value and leave the token behind.
  out = out.replace(BEARER_RE, (m: string) => `${m.split(/\s+/)[0]} [REDACTED]`);
  out = out.replace(
    URI_CREDENTIALS_RE,
    (_m, scheme: string, user: string) => `${scheme}${user}:[REDACTED]@`,
  );
  out = out.replace(
    NAMED_SECRET_RE,
    (_m, name: string, cap: string) => `${name}***${redactSecret(cap)}***`,
  );
  out = out.replace(KNOWN_TOKEN_RE, (m) => redactSecret(m));
  return out.slice(0, maxLen);
}
