import { createHash, randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { redactSecret } from '../redact';

export interface SecretRule {
  id: string;
  name: string;
  severity: ScanFinding['severity'];
  pattern: RegExp;
  remediation: string;
  /**
   * Optional post-match filter (false = not a finding). Used to drop values that are public by design
   * or obvious placeholders without needing regex lookaheads.
   */
  accept?: (raw: string) => boolean;
  /**
   * Optional context-aware post-match filter (false = not a finding). Used for shared key formats
   * like Google `AIza...` keys where only specific contexts (e.g. Gemini API usage) are real leaks.
   */
  acceptMatch?: (match: SecretMatch) => boolean;
  /**
   * Optional: recognise a match that is meant to ship in browsers. 'info' = a known public client
   * identifier (e.g. an Alchemy key); 'low' = an unknown key inside a browser config object full of
   * public identifiers. null = may be a real secret, reported at `severity`.
   */
  publicIdentifier?: (match: SecretMatch) => PublicVerdict | null;
}

/** Rule ids and severities of the two "probably public" notes; the methodology page reads them. */
export const SECRET_NOTE_RULES = {
  publicIdentifier: { ruleId: 'secret.public_client_identifier', severity: 'info' },
  browserConfigKey: { ruleId: 'secret.browser_config_key', severity: 'low' },
} as const;

export interface PublicVerdict {
  severity: 'info' | 'low';
  /** What the value is, e.g. 'Alchemy API key (public RPC key)'. */
  label: string;
}

export interface SecretMatch {
  /** The captured value. */
  raw: string;
  /** Full assignment name, e.g. 'alchemyApiKey' or 'NEXT_PUBLIC_ALCHEMY_API_KEY'. */
  name: string;
  /** A few hundred characters around the match (e.g. to recognise a Firebase config object). */
  context: string;
}

/** Build-tool prefixes that only say a variable is exposed to the browser, not that it is safe there. */
const ENV_EXPOSURE_PREFIX_RE =
  /^(?:NEXT_PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_|REACT_APP_|VUE_APP_|VITE_|GATSBY_|PUBLIC_)/;
/** A name with one of these words is never treated as public, whatever else it says. */
const SECRET_NAME_RE = /secret|private|admin|server|service|master|root/;
/** Values with a secret-key prefix (sk_, rk_, Statsig secret-...) are never public. */
const SECRET_VALUE_RE = /^(?:secret|sk|rk)[-_.]/i;

/** Value formats that only exist as browser-side keys. */
const PUBLIC_VALUE_FORMATS: Array<[RegExp, string]> = [
  [/^client-[A-Za-z0-9]{20,}$/, 'Client-side SDK key (client-…, e.g. Statsig or Privy)'],
  [/^phc_[A-Za-z0-9]{20,}$/, 'PostHog project API key'],
  [/^pub[0-9a-f]{32}$/, 'Datadog browser client token'],
  [/^pk\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/, 'Mapbox public access token'],
];

/** Whole words in an assignment name that mark a key meant for browsers. */
const PUBLIC_NAME_TOKENS: Array<[string, string]> = [
  ['publishable', 'Publishable key'],
  ['public', 'Public API key'],
  ['client', 'Client-side API key'],
  ['browser', 'Browser API key'],
  ['frontend', 'Browser API key'],
  ['sitekey', 'CAPTCHA site key'],
  ['dsn', 'Error-reporting DSN (e.g. Sentry)'],
];
/** "search" alone is too broad (paid search APIs use secret keys); only search-as-a-service browser keys. */
const SEARCH_ONLY_PROVIDER_RE = /algolia|typesense|meili/i;

/** Providers whose browser keys are public by design (matched anywhere in the joined name). */
const PUBLIC_PROVIDERS: Array<[RegExp, string]> = [
  [/alchemy/, 'Alchemy API key (public RPC key)'],
  [/infura/, 'Infura API key / project ID'],
  [/walletconnect|reown/, 'WalletConnect / Reown project ID'],
  [/recaptcha|hcaptcha|turnstile/, 'CAPTCHA site key'],
  [/segment|amplitude|mixpanel|posthog|statsig|rudderstack/, 'Analytics / feature-flag client key'],
  [/bugsnag|logrocket/, 'Error-monitoring client key'],
  [/mapbox/, 'Mapbox public token'],
];

/** 'NEXT_PUBLIC_ALCHEMY_API_KEY' -> ['alchemy', 'api', 'key']; 'algoliaSearchApiKey' -> ['algolia', 'search', 'api', 'key']. */
function nameTokens(name: string): string[] {
  return name
    .replace(ENV_EXPOSURE_PREFIX_RE, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** apiKey sitting in a Firebase web config object ({ apiKey, authDomain, projectId, appId, ... }). */
function inFirebaseConfig(context: string): boolean {
  return (
    /\bauthDomain\s*["']?\s*:/.test(context) &&
    /\b(?:messagingSenderId|storageBucket|appId|projectId)\s*["']?\s*:/.test(context)
  );
}

const GEMINI_KEY_NAME_RE =
  /(?:gemini|genai|google[_-]?ai|google[_-]?generative[_-]?ai|vertex[_-]?ai)/i;
const GEMINI_SDK_OR_ENDPOINT_RE =
  /\b(?:GoogleGenAI|GoogleGenerativeAI|generativelanguage\.googleapis\.com)\b|@google\/(?:genai|generative-ai)/;
const GOOGLE_MAPS_CONTEXT_RE = /maps\.googleapis\.com|google\.maps\.|MAPS_API_KEY|mapsApiKey/i;

/**
 * `AIza...` keys are shared by Firebase web config / Google Maps (public by design) and Google
 * Gemini API keys (billed secrets often leaked in AI-built apps). Only flag when assigned to a
 * Gemini/Google-AI identifier or sitting directly inside Gemini SDK / endpoint usage.
 */
function isGeminiApiKeyMatch({ raw, context }: SecretMatch): boolean {
  if (isPlaceholder(raw)) return false;
  const idx = context.indexOf(raw);
  const before = idx >= 0 ? context.slice(Math.max(0, idx - 120), idx) : context;
  const assignedMatch = /([A-Za-z0-9_$-]+)["']?\s*[=:]\s*['"]?$/.exec(before);
  if (assignedMatch && GEMINI_KEY_NAME_RE.test(assignedMatch[1])) return true;

  const near = idx >= 0 ? context.slice(Math.max(0, idx - 180), idx + raw.length + 180) : context;
  if (inFirebaseConfig(near) || GOOGLE_MAPS_CONTEXT_RE.test(near)) return false;
  return GEMINI_SDK_OR_ENDPOINT_RE.test(near);
}

/**
 * Known public client identifiers (WalletConnect/Reown project IDs, Alchemy/Infura keys, analytics
 * write keys, CAPTCHA site keys, Algolia search-only keys, Firebase web config, ...). Returns a
 * label, or null when the value may be a real secret. Real secret formats (sk_live_, AKIA, ghp_,
 * private keys, service_role JWTs) are separate rules and never reach this check.
 */
export function publicClientIdentifier({ raw, name, context }: SecretMatch): string | null {
  const tokens = nameTokens(name);
  const joined = tokens.join('');
  if (SECRET_NAME_RE.test(joined) || SECRET_VALUE_RE.test(raw)) return null;
  for (const [re, label] of PUBLIC_VALUE_FORMATS) if (re.test(raw)) return label;
  for (const [token, label] of PUBLIC_NAME_TOKENS) if (tokens.includes(token)) return label;
  if (tokens.includes('search') && SEARCH_ONLY_PROVIDER_RE.test(`${name} ${context}`))
    return 'Search-only API key (e.g. Algolia)';
  for (const [re, label] of PUBLIC_PROVIDERS) if (re.test(joined)) return label;
  if (joined === 'apikey' && inFirebaseConfig(context)) return 'Firebase web config apiKey';
  return null;
}

/** `name: "value"` / `name = 'value'` pairs (JS object literals, JSON, env-style assignments). */
const ASSIGNMENT_RE = /([A-Za-z_$][\w$]*)["']?\s*[:=]\s*["']([^"'\s]{8,200})["']/g;
/** Public identifiers that must sit next to an unknown key before it counts as browser config. */
const MIN_PUBLIC_NEIGHBOURS = 2;

/**
 * Names of the other assignments in `context` whose values are public client identifiers
 * (WalletConnect project ID, Privy/Statsig client keys, Stripe publishable key, ...).
 */
function publicNeighbours(context: string, ownName: string): string[] {
  const names = new Set<string>();
  for (const m of context.matchAll(ASSIGNMENT_RE)) {
    const [, name, value] = m;
    if (name === ownName || names.has(name)) continue;
    if (
      isPublicByDesignKey(value) ||
      publicClientIdentifier({ raw: value, name, context }) !== null
    )
      names.add(name);
    else if (/projectid$/i.test(name) && /^[0-9a-f]{32}$/i.test(value)) names.add(name); // WalletConnect/Reown
  }
  return [...names];
}

/**
 * How a generic api-key match should be rated when it is meant for browsers: info for a known public
 * client identifier; low for an unknown key that sits in a client config object together with at
 * least MIN_PUBLIC_NEIGHBOURS public identifiers (e.g. Uniswap's `tradingApiKey` next to
 * `walletConnectProjectId`, `privyClientId` and `statsigApiKey`: a first-party API-gateway key the
 * app sends from every browser). Names with secret/private/admin/server/... and secret-prefixed
 * values are never downgraded; known secret formats (sk_live_, AKIA, ghp_, ...) are separate rules.
 */
export function browserKeyVerdict(match: SecretMatch): PublicVerdict | null {
  const label = publicClientIdentifier(match);
  if (label) return { severity: 'info', label };
  if (SECRET_NAME_RE.test(nameTokens(match.name).join('')) || SECRET_VALUE_RE.test(match.raw))
    return null;
  const neighbours = publicNeighbours(match.context, match.name);
  if (neighbours.length < MIN_PUBLIC_NEIGHBOURS) return null;
  return {
    severity: 'low',
    label: `API key in a browser config object next to public client identifiers (${neighbours.slice(0, 4).join(', ')})`,
  };
}

/** The whole identifier a generic match was assigned to: `alchemyApiKey`, not just `ApiKey`. */
function assignmentName(content: string, m: RegExpExecArray): string {
  const floor = Math.max(0, m.index - 64);
  let start = m.index;
  while (start > floor && /[A-Za-z0-9_$.-]/.test(content[start - 1])) start -= 1;
  const head = /^[A-Za-z0-9_$-]*/.exec(m[0])?.[0] ?? '';
  const full = content.slice(start, m.index) + head;
  return full.slice(full.lastIndexOf('.') + 1); // process.env.NEXT_PUBLIC_X -> NEXT_PUBLIC_X
}

/**
 * Compact JWT: header.payload.signature.
 * The lookbehind means a match can only start at the beginning of a token, and every segment is bounded,
 * so adversarial input ("eyJ" repeated, megabyte-long base64url runs) stays linear instead of O(n^2).
 */
const JWT_PATTERN_SOURCE =
  '(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,2048}\\.[A-Za-z0-9_-]{5,4096}\\.[A-Za-z0-9_-]{5,1024}';

export function jwtRole(jwt: string): string | null {
  try {
    const parts = jwt.split('.');
    if (parts.length < 2) return null;
    const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf8');
    const payload = JSON.parse(payloadJson) as { role?: unknown };
    return typeof payload.role === 'string' ? payload.role : null;
  } catch {
    return null;
  }
}

/** Only the signed `role` claim decides; nearby words like "service_role" in the source do not. */
function isSupabaseServiceRoleJwt(raw: string): boolean {
  return raw.startsWith('eyJ') && jwtRole(raw) === 'service_role';
}

/** Keys that are meant to ship in browsers: reporting them as secrets is a false alarm. */
export function isPublicByDesignKey(value: string): boolean {
  if (/^pk_(?:live|test)_/.test(value)) return true; // Stripe publishable
  if (/^(?:sk|rk)_test_/.test(value)) return true; // Stripe test-mode, not production secrets
  if (/^AIza[0-9A-Za-z_-]{20,}$/.test(value)) return true; // Firebase / Google web API keys
  if (/^sb_publishable_/.test(value)) return true; // Supabase new-style publishable key
  if (value.startsWith('eyJ')) {
    const role = jwtRole(value);
    if (role === 'anon' || role === 'authenticated') return true; // Supabase anon / user JWTs
  }
  return false;
}

const PLACEHOLDER_RE =
  /^(?:your|my|example|sample|dummy|test|fake|demo|placeholder|changeme|change[_-]?me|replace|insert|todo|xxx|<)/i;

export function isPlaceholder(value: string): boolean {
  if (PLACEHOLDER_RE.test(value)) return true;
  if (new Set(value.toLowerCase()).size < 5) return true; // "aaaaaaaaaaaaaaaa", "1111-1111-..."
  return false;
}

/** Values another, more specific rule already reports; the generic rule skips them to avoid double counting. */
const SPECIFIC_PREFIX_RE =
  /^(?:AKIA|sk_live_|rk_live_|sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sb_secret_|xox[abposr]-)/;

export const SECRET_RULES: SecretRule[] = [
  {
    id: 'aws_access_key',
    name: 'AWS Access Key ID',
    severity: 'critical',
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
    remediation:
      'Rotate the key in IAM, remove it from client bundles, and use server-side credentials or short-lived roles.',
  },
  {
    id: 'aws_secret_key',
    name: 'AWS Secret Access Key',
    severity: 'critical',
    pattern:
      /\b(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    remediation: 'Rotate immediately; never embed AWS secrets in frontend code.',
  },
  {
    id: 'stripe_live',
    name: 'Stripe Live Secret Key',
    severity: 'critical',
    pattern: /\b(sk_live_[0-9a-zA-Z]{16,})\b/g,
    remediation: 'Revoke the key in Stripe Dashboard and move payment logic server-side.',
  },
  {
    id: 'stripe_restricted',
    name: 'Stripe Restricted Key',
    severity: 'high',
    pattern: /\b(rk_live_[0-9a-zA-Z]{16,})\b/g,
    remediation: 'Rotate the restricted key and restrict by IP/environment.',
  },
  {
    id: 'openai',
    name: 'OpenAI API Key',
    severity: 'critical',
    // Current formats (sk-proj-, sk-svcacct-, sk-admin-) plus the legacy sk-<alnum> form.
    // Never matches sk-ant-: "ant" is shorter than the 20-char legacy body and is not a listed prefix.
    pattern:
      /\b(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}))(?![A-Za-z0-9_-])/g,
    remediation: 'Revoke and reissue the key; proxy OpenAI calls through your backend.',
  },
  {
    id: 'anthropic',
    name: 'Anthropic API Key',
    severity: 'critical',
    pattern: /\b(sk-ant-[A-Za-z0-9\-_]{20,})\b/g,
    remediation: 'Rotate the key and keep Anthropic calls server-side only.',
  },
  {
    id: 'gemini_api_key',
    name: 'Google Gemini API Key',
    severity: 'high',
    pattern: /\b(AIza[0-9A-Za-z_-]{30,45})\b/g,
    remediation:
      'Revoke and rotate the key in Google AI Studio / Google Cloud, remove it from browser bundles, and proxy Gemini API calls through your backend.',
    acceptMatch: isGeminiApiKeyMatch,
  },
  {
    id: 'github_pat',
    name: 'GitHub Personal Access Token',
    severity: 'critical',
    // Classic (ghp_) and fine-grained (github_pat_) personal access tokens.
    pattern: /\b(ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})(?![A-Za-z0-9_])/g,
    remediation: 'Revoke the token on GitHub and use a backend integration.',
  },
  {
    id: 'github_oauth',
    name: 'GitHub OAuth Token',
    severity: 'high',
    // OAuth (gho_), user-to-server (ghu_), server-to-server (ghs_) and refresh (ghr_) tokens.
    pattern: /\b(gh[ousr]_[A-Za-z0-9]{36,})\b/g,
    remediation: 'Revoke and re-authenticate; never ship GitHub tokens to browsers.',
  },
  {
    id: 'slack_token',
    name: 'Slack Token',
    severity: 'high',
    // Bot (xoxb-), user (xoxp-), app-level (xoxa-), refresh (xoxr-), legacy (xoxo-, xoxs-) tokens.
    pattern: /\b(xox[abposr]-[A-Za-z0-9-]{20,255})(?![A-Za-z0-9-])/g,
    remediation:
      'Revoke the token in your Slack app settings and call Slack only from your backend.',
  },
  {
    id: 'supabase_service_role',
    name: 'Supabase service_role JWT',
    severity: 'critical',
    pattern: new RegExp(JWT_PATTERN_SOURCE, 'g'),
    remediation:
      'Treat service_role as root DB access — remove from client code and rotate keys in Supabase.',
    accept: isSupabaseServiceRoleJwt,
  },
  {
    id: 'supabase_secret_key',
    name: 'Supabase secret key',
    severity: 'critical',
    pattern: /\b(sb_secret_[A-Za-z0-9_-]{16,})(?![A-Za-z0-9_-])/g,
    remediation:
      'Treat the secret key as root DB access — remove from client code and rotate it in Supabase.',
  },
  {
    id: 'firebase_private_key',
    name: 'Firebase / GCP Private Key',
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
    remediation:
      'Remove private keys from repos and bundles; use environment-isolated service accounts.',
  },
  {
    id: 'generic_api_key',
    name: 'Hardcoded API key assignment',
    severity: 'high',
    // Also matches quoted JSON names: "api_key": "..."
    pattern: /(?:api[_-]?key|apikey|secret[_-]?key)["']?\s*[=:]\s*['"]([A-Za-z0-9_\-]{16,})['"]/gi,
    remediation:
      'Move secrets to server environment variables and reference them only at build time for public anon keys.',
    accept: (raw) =>
      !isPublicByDesignKey(raw) && !isPlaceholder(raw) && !SPECIFIC_PREFIX_RE.test(raw),
    publicIdentifier: browserKeyVerdict,
  },
];

function browserKeyFinding(
  verdict: PublicVerdict,
  raw: string,
  name: string,
  location: string,
): ScanFinding {
  const evidence = `Redacted preview: ${redactSecret(raw)} (assigned to ${name || 'an api key field'})`;
  if (verdict.severity === 'info') {
    return {
      id: randomUUID(),
      severity: SECRET_NOTE_RULES.publicIdentifier.severity,
      category: 'info_disclosure',
      ruleId: SECRET_NOTE_RULES.publicIdentifier.ruleId,
      title: 'Public client identifier (not a secret)',
      description: `${verdict.label}: a public client identifier, not a secret. It is meant to ship in browser code, so it is not counted as a leaked key.`,
      evidence,
      location,
      remediation:
        'No rotation needed. Restrict it in the provider dashboard (allowed domains or origins, rate limits) so other sites cannot use your quota.',
    };
  }
  return {
    id: randomUUID(),
    severity: SECRET_NOTE_RULES.browserConfigKey.severity,
    category: 'secret',
    ruleId: SECRET_NOTE_RULES.browserConfigKey.ruleId,
    title: 'API key shipped in browser config (probably public)',
    description: `${verdict.label}. Keys shipped this way are usually meant for browsers (for example a first-party API gateway or usage-plan key), so it is not rated as a leaked secret. Check what it unlocks.`,
    evidence,
    location,
    remediation:
      'Confirm the key only grants what any visitor may do (public, rate limited, origin restricted). If it unlocks private data or paid actions, rotate it and move the call server-side.',
  };
}

/** Stable, non-reversible identity for de-duplication so the raw value is never kept as a map key. */
export function fingerprint(raw: string): string {
  return createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

/**
 * "Probably public" notes (info or low) by value fingerprint, so a later, stronger finding for the
 * same value can replace the note instead of being hidden by it. `superseded` collects the notes
 * that were replaced; the caller removes them from its findings.
 */
export interface WeakNotes {
  notes: Map<string, ScanFinding[]>;
  superseded: Set<ScanFinding>;
}

/**
 * `reported`, when given, collects a fingerprint of every value reported here as a real finding,
 * so a later check can skip a value that one of these rules already reported (the value itself is
 * never kept). A value that only got a "probably public" note is not added to `reported`; it is
 * recorded in `weak` instead.
 */
export function scanTextForSecrets(
  content: string,
  location: string,
  reported?: Set<string>,
  weak?: WeakNotes,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const seen = new Set<string>();

  for (const rule of SECRET_RULES) {
    rule.pattern.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.pattern.exec(content)) !== null) {
      if (m[0].length === 0) {
        rule.pattern.lastIndex += 1;
        continue;
      }
      const raw = m[1] || m[0];
      if (rule.accept && !rule.accept(raw)) continue;
      const context =
        rule.acceptMatch || rule.publicIdentifier
          ? content.slice(Math.max(0, m.index - 300), m.index + m[0].length + 300)
          : '';
      const name = rule.acceptMatch || rule.publicIdentifier ? assignmentName(content, m) : '';
      if (rule.acceptMatch && !rule.acceptMatch({ raw, name, context })) continue;

      const key = `${rule.id}:${fingerprint(raw)}`;
      if (seen.has(key)) continue;
      seen.add(key);

      if (rule.publicIdentifier) {
        const verdict = rule.publicIdentifier({ raw, name, context });
        if (verdict) {
          const note = browserKeyFinding(verdict, raw, name, location);
          findings.push(note);
          if (weak) {
            const fp = fingerprint(raw);
            weak.notes.set(fp, [...(weak.notes.get(fp) ?? []), note]);
          }
          continue;
        }
      }
      reported?.add(fingerprint(raw));

      findings.push({
        id: randomUUID(),
        severity: rule.severity,
        category: 'secret',
        title: rule.name,
        description: `Possible ${rule.name} exposed in delivered content.`,
        evidence: `Redacted preview: ${redactSecret(raw)}`,
        location,
        remediation: rule.remediation,
      });
    }
    rule.pattern.lastIndex = 0;
  }

  return findings;
}

/**
 * Replace every known secret format in `text` with its redacted preview.
 * Last-line guard for any body-derived text that is about to be placed in a finding or log line.
 */
export function redactKnownSecrets(text: string): string {
  let out = text;
  for (const rule of SECRET_RULES) {
    rule.pattern.lastIndex = 0;
    out = out.replace(rule.pattern, (match: string, ...args: unknown[]) => {
      const offset =
        typeof args[args.length - 2] === 'number' ? (args[args.length - 2] as number) : 0;
      const group = args[0];
      const raw = typeof group === 'string' && group ? group : match;
      if (rule.accept && !rule.accept(raw)) return match;
      if (rule.acceptMatch) {
        const context = out.slice(Math.max(0, offset - 300), offset + match.length + 300);
        if (!rule.acceptMatch({ raw, name: '', context })) return match;
      }
      return match.replace(raw, redactSecret(raw));
    });
    rule.pattern.lastIndex = 0;
  }
  return out;
}
