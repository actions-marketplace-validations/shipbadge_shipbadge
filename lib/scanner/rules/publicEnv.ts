import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { redactSecret } from '../redact';
import { fingerprint, isPlaceholder, isPublicByDesignKey, publicClientIdentifier } from './secrets';

/**
 * Secret-named public environment variables with a real value in the page's own data payloads.
 *
 * Frameworks ship every variable with a public prefix (NEXT_PUBLIC_, VITE_, ...) to every browser.
 * When the name says "secret", "service role", "password", "database url" or names a provider key
 * that is never meant for browsers (OpenAI, Anthropic, ...), the value was almost certainly put
 * there by mistake. This reads only what the page already served: the `__NEXT_DATA__` JSON script
 * and the React Server Component flight data (`self.__next_f.push([1,"..."])`). It makes no
 * request. It cannot see a name the bundler already inlined into a script (the value is there,
 * but the name is gone); the ordinary secret rules cover values with a known format.
 *
 * Only real JSON properties count: the payloads are parsed, and the property names are read from
 * the parsed objects. A name inside a longer string (documentation that shows an example .env, a
 * code sample, prose) is a string value, never a property, so it cannot fire. Parsing is linear,
 * and the input, the work and the number of findings are capped.
 */

export const PUBLIC_ENV_RULE = {
  ruleId: 'secret.public_env_name',
  /** Same as a hardcoded API key assignment: a value under a secret-sounding name, format not verified. */
  severity: 'high',
} as const;

/** Characters of page HTML read (the engine already caps a page at 750 KB quick / 1.5 MB deep). */
const MAX_INPUT_CHARS = 1_600_000;
/** `self.__next_f.push(...)` calls read. */
const MAX_PUSHES = 5_000;
/** `__NEXT_DATA__` mentions examined. */
const MAX_NEXT_DATA_MENTIONS = 3;
/** JSON values visited across all payloads. */
const MAX_NODES = 300_000;
/** Findings returned. */
const MAX_FINDINGS = 5;
const MIN_VALUE_CHARS = 8;
const MAX_VALUE_CHARS = 4_096;

/** Build-tool prefixes that ship a variable to the browser. The rest of the name is captured. */
const PUBLIC_NAME_RE =
  /^(?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|VITE|REACT_APP|GATSBY|PUBLIC)_([A-Z0-9_]{1,80})$/;

/**
 * Words (whole, between underscores) that make a public name clearly secret. Deliberately short:
 * a generic API_KEY or TOKEN alone is not enough, because many of those are public by design.
 */
const SECRET_PARTS = [
  '_SECRET_',
  '_SERVICE_ROLE_',
  '_PRIVATE_KEY_',
  '_PASSWORD_',
  '_DATABASE_URL_',
  // Provider keys that are never browser keys.
  '_OPENAI_API_KEY_',
  '_ANTHROPIC_API_KEY_',
  '_OPENROUTER_API_KEY_',
  '_SENDGRID_API_KEY_',
  '_RESEND_API_KEY_',
] as const;

/** A last word that says the value describes the secret (a label, a switch, a length) rather than being it. */
const DESCRIPTIVE_LAST_WORDS: ReadonlySet<string> = new Set([
  'NAME',
  'LABEL',
  'TITLE',
  'TEXT',
  'MESSAGE',
  'PLACEHOLDER',
  'HEADER',
  'FIELD',
  'PATH',
  'ENABLED',
  'DISABLED',
  'REQUIRED',
  'LENGTH',
  'HINT',
]);

/** A name that is a secret-sounding public env name, or null. */
function secretPublicName(name: string): string | null {
  if (name.length > 100) return null;
  const m = PUBLIC_NAME_RE.exec(name);
  if (!m) return null;
  const rest = `_${m[1]}_`;
  if (!SECRET_PARTS.some((p) => rest.includes(p))) return null;
  const last = m[1].slice(m[1].lastIndexOf('_') + 1);
  return DESCRIPTIVE_LAST_WORDS.has(last) ? null : name;
}

const BOOLEANISH_RE = /^(?:true|false|null|undefined|none|nan|0|1)$/i;
/** Text that shows a value is a stand-in: ellipses, x-runs, <tags>, ${vars}, process.env, "example". */
const PLACEHOLDER_ANYWHERE_RE =
  /\.{3}|\u2026|xxxx|\*{3}|<[^>\s]*>|\$\{|process\.env|import\.meta|your[_-]|example|placeholder|changeme|redacted/i;
/** An environment variable name used as the value (OPENAI_API_KEY): a reference, not a secret. */
const ENV_NAME_VALUE_RE = /^[A-Z][A-Z0-9_]*$/;
const SENTRY_DSN_RE = /^https:\/\/[0-9a-f]{16,}(?::[0-9a-f]*)?@[^/\s]*sentry[^/\s]*\/\d+/i;
const RECAPTCHA_SITE_KEY_RE = /^6L[A-Za-z0-9_-]{38}$/;
const TURNSTILE_SITE_KEY_RE = /^0x[0-9A-Za-z_-]{20,}$/;
/** http(s) links and absolute paths are addresses, not credentials (a database URL has another scheme or credentials). */
const WEB_ADDRESS_RE = /^(?:https?:\/\/|\/)/i;

/** Values that are public by design, empty, short, placeholders or framework references. */
function isRealSecretValue(value: string): boolean {
  if (value.length < MIN_VALUE_CHARS || value.length > MAX_VALUE_CHARS) return false;
  if (/\s/.test(value) || BOOLEANISH_RE.test(value)) return false;
  // React Server Components refer to other chunks with "$L12", "$undefined", "$@3", "$Sreact.x":
  // a "$" prefix with no second "$". (A bcrypt hash has more of them.)
  if (value.startsWith('$') && value.indexOf('$', 1) === -1) return false;
  if (PLACEHOLDER_ANYWHERE_RE.test(value) || isPlaceholder(value)) return false;
  if (ENV_NAME_VALUE_RE.test(value)) return false;
  if (isPublicByDesignKey(value)) return false;
  if (publicClientIdentifier({ raw: value, name: '', context: '' }) !== null) return false;
  if (RECAPTCHA_SITE_KEY_RE.test(value) || TURNSTILE_SITE_KEY_RE.test(value)) return false;
  if (SENTRY_DSN_RE.test(value)) return false;
  if (WEB_ADDRESS_RE.test(value) && !/^https?:\/\/[^/\s@]+:[^/\s@]+@/i.test(value)) return false;
  return true;
}

interface Candidate {
  name: string;
  value: string;
}

/** Visit every object property of parsed JSON (iteratively, no recursion) and collect secret-named string pairs. */
function collectCandidates(root: unknown, budget: { nodes: number }, out: Candidate[]): void {
  const stack: unknown[] = [root];
  while (stack.length > 0 && budget.nodes > 0) {
    const node = stack.pop();
    budget.nodes -= 1;
    if (node === null || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (const item of node) stack.push(item);
      continue;
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (typeof value === 'string') {
        if (secretPublicName(key) !== null && isRealSecretValue(value)) {
          out.push({ name: key, value });
        }
      } else if (typeof value === 'object' && value !== null) {
        stack.push(value);
      }
    }
  }
}

function tryParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** The JSON text of the `<script id="__NEXT_DATA__">` element, or null. */
function nextDataJson(html: string): string | null {
  let from = 0;
  for (let n = 0; n < MAX_NEXT_DATA_MENTIONS; n++) {
    const at = html.indexOf('__NEXT_DATA__', from);
    if (at === -1) return null;
    from = at + 1;
    // The mention must sit inside an opening <script ...> tag.
    const open = html.lastIndexOf('<', at);
    if (open === -1 || !html.startsWith('<script', open)) continue;
    const tagEnd = html.indexOf('>', at);
    if (tagEnd === -1 || tagEnd - open > 600) continue;
    const close = html.indexOf('</script', tagEnd);
    if (close === -1) return null;
    return html.slice(tagEnd + 1, close);
  }
  return null;
}

/** The text carried by the `self.__next_f.push([1,"..."])` calls, in order. */
function flightText(html: string): string {
  const parts: string[] = [];
  let size = 0;
  let from = 0;
  for (let n = 0; n < MAX_PUSHES; n++) {
    const call = html.indexOf('self.__next_f.push(', from);
    if (call === -1) break;
    const argStart = call + 'self.__next_f.push('.length;
    const end = html.indexOf('</script', argStart);
    if (end === -1) break;
    from = end;
    let arg = html.slice(argStart, end).trimEnd();
    while (arg.endsWith(';')) arg = arg.slice(0, -1).trimEnd();
    if (arg.endsWith(')')) arg = arg.slice(0, -1);
    const parsed = tryParse(arg);
    if (Array.isArray(parsed) && typeof parsed[1] === 'string') {
      parts.push(parsed[1]);
      size += parsed[1].length;
      if (size > MAX_INPUT_CHARS) break;
    }
  }
  return parts.join('');
}

/**
 * Findings for secret-named public env variables that carry a real value in the page's payloads.
 * `reported` holds fingerprints of values another secret rule already reported: those are skipped,
 * and every value found here is added, so nothing is reported twice. The raw value is never kept.
 */
export function scanPublicEnvNames(
  html: string,
  location: string,
  reported: Set<string> = new Set(),
): ScanFinding[] {
  const input = html.length > MAX_INPUT_CHARS ? html.slice(0, MAX_INPUT_CHARS) : html;
  const candidates: Candidate[] = [];
  const budget = { nodes: MAX_NODES };

  const nextData = nextDataJson(input);
  if (nextData !== null) collectCandidates(tryParse(nextData), budget, candidates);

  if (input.includes('self.__next_f.push(')) {
    const flight = flightText(input);
    // Rows look like `1a:["$","div",null,{...}]`; text rows and module rows are not JSON and are skipped.
    let pos = 0;
    while (pos < flight.length && budget.nodes > 0 && candidates.length < MAX_FINDINGS * 4) {
      let eol = flight.indexOf('\n', pos);
      if (eol === -1) eol = flight.length;
      const colon = flight.indexOf(':', pos);
      if (colon !== -1 && colon < eol && colon - pos <= 8) {
        const first = flight.charCodeAt(colon + 1);
        if (first === 0x5b /* [ */ || first === 0x7b /* { */) {
          collectCandidates(tryParse(flight.slice(colon + 1, eol)), budget, candidates);
        }
      }
      pos = eol + 1;
    }
  }

  const findings: ScanFinding[] = [];
  const seen = new Set<string>();
  for (const { name, value } of candidates) {
    if (findings.length >= MAX_FINDINGS) break;
    const fp = fingerprint(value);
    if (reported.has(fp) || seen.has(`${name}:${fp}`)) continue;
    seen.add(`${name}:${fp}`);
    reported.add(fp);
    // Short values show less: nothing under 16 characters, 2 at each end under 24, else the usual 4.
    const visible = value.length >= 24 ? 4 : value.length >= 16 ? 2 : value.length;
    findings.push({
      id: randomUUID(),
      severity: PUBLIC_ENV_RULE.severity,
      category: 'secret',
      ruleId: PUBLIC_ENV_RULE.ruleId,
      title: 'Secret-named public environment variable has a value in the page',
      description:
        "A variable with a public prefix and a secret-sounding name carries a value in the page's own data. The prefix means the build tool sends it to every visitor. This check reads only the page's data (__NEXT_DATA__ and server component payloads); it cannot see names the bundler already inlined into scripts.",
      evidence: `Name: ${name}. Redacted preview: ${redactSecret(value, visible, visible)}`,
      location,
      remediation: `Rename it without the public prefix so it stays on the server, read it in server code only, and rotate the value, because it has already been served to every visitor.`,
    });
  }
  return findings;
}
