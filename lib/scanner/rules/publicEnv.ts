import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { redactSecret } from '../redact';
import {
  fingerprint,
  isPlaceholder,
  isPublicByDesignKey,
  publicClientIdentifier,
  type WeakNotes,
} from './secrets';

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
  /**
   * Same as a hardcoded API key assignment: a value under a secret-sounding name, format not
   * verified. It is the severity of a value that is not a plain word.
   */
  severity: 'high',
  /** A plain word (letters only) under such a name: it may be a secret or only a label. */
  lowSeverity: 'low',
} as const;

type Tier = 'high' | 'low';
const SEVERITY_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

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
 * The secret word must END the name (a trailing _KEY, _VALUE, _TOKEN or a number is allowed), so
 * PASSWORD_RESET_ROUTE, SECRET_SANTA_DATE or OPENAI_API_KEY_NAME do not qualify. Deliberately
 * short: a generic API_KEY or TOKEN alone is not enough, because many of those are public by
 * design, and a name ending in SITE_KEY, PUBLISHABLE_KEY or ANON_KEY never matches.
 */
const SECRET_NAME_RE =
  /(?:^|_)(SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|DATABASE_URL|(?:OPENAI|ANTHROPIC|OPENROUTER|SENDGRID|RESEND)_API_KEY)(?:_(?:KEY|VALUE|TOKEN))?(?:_?[0-9]{1,3})?$/;

/** The secret word a public env name ends in, or null. */
function secretTerm(name: string): string | null {
  if (name.length > 100) return null;
  const m = PUBLIC_NAME_RE.exec(name);
  if (!m) return null;
  return SECRET_NAME_RE.exec(m[1])?.[1] ?? null;
}

const BOOLEANISH_RE = /^(?:true|false|null|undefined|none|nan|0|1)$/i;
/** Text that shows a value is a stand-in: ellipses, x-runs, <tags>, ${vars}, process.env, "example". */
const PLACEHOLDER_ANYWHERE_RE =
  /\.{3}|\u2026|xxxx|\*{3}|<[^<>\s]*>|\$\{|process\.env|import\.meta|your[_-]|example|placeholder|changeme|redacted/i;
/** An environment variable name used as the value (OPENAI_API_KEY): a reference, not a secret. */
const ENV_NAME_VALUE_RE = /^[A-Z][A-Z0-9_]*$/;
const EMAIL_RE = /^[^\s@:/]{1,64}@[^\s@:/]{1,255}\.[A-Za-z]{2,}$/;
const DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9:.+Z-]*)?$/;
const URL_SCHEME_RE = /^[a-z][a-z0-9+.-]{1,20}:\/\//i;
/** Letters with single - or _ between words: "letmein", "correct-horse-battery". */
const PLAIN_WORD_RE = /^[A-Za-z]+(?:[-_][A-Za-z]+)*$/;
const MAX_PLAIN_WORD_CHARS = 32;
/** Host suffixes that only resolve inside a machine or a private network. */
const PRIVATE_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.lan',
  '.home',
  '.corp',
  '.localdomain',
  '.test',
  '.invalid',
  '.example',
];

/** True for an address another visitor can reach: not loopback, private, link-local or a bare name. */
function isPublicHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (host.startsWith('[')) {
    const v6 = host.slice(1, -1);
    return !(
      v6 === '::' ||
      v6 === '::1' ||
      /^(?:f[cd]|fe[89ab])/.test(v6) ||
      v6.startsWith('::ffff:')
    );
  }
  const v4 = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$/.exec(host);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    return true;
  }
  if (!host.includes('.')) return false; // "db", "postgres": a container or LAN name
  return !PRIVATE_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

function parseUrl(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

/**
 * How a value under a qualifying name is rated: 'high' for a value that looks like a credential,
 * 'low' for a plain word (it may be a secret or only a label), null when it is empty, short, a
 * placeholder, a framework reference, public by design, or not a credential at all (an email, a
 * date, a route, a web address, text with spaces or non-ASCII characters).
 */
function classifyValue(value: string, term: string): Tier | null {
  if (value.length < MIN_VALUE_CHARS || value.length > MAX_VALUE_CHARS) return null;
  // Printable ASCII only: no whitespace, control or non-ASCII characters.
  if (/[^\x21-\x7e]/.test(value) || BOOLEANISH_RE.test(value)) return null;
  // React Server Components refer to other chunks with "$L12", "$undefined", "$@3", "$Sreact.x":
  // a "$" prefix with no second "$". (A bcrypt hash has more of them.)
  if (value.startsWith('$') && value.indexOf('$', 1) === -1) return null;
  if (PLACEHOLDER_ANYWHERE_RE.test(value) || isPlaceholder(value)) return null;
  if (ENV_NAME_VALUE_RE.test(value)) return null;
  if (isPublicByDesignKey(value)) return null;
  if (publicClientIdentifier({ raw: value, name: '', context: '' }) !== null) return null;
  if (EMAIL_RE.test(value) || DATE_RE.test(value)) return null;
  if (value.startsWith('/') || value.startsWith('./') || value.startsWith('~/')) return null;

  if (URL_SCHEME_RE.test(value)) {
    const url = parseUrl(value);
    if (term === 'DATABASE_URL') {
      return url && url.password !== '' && isPublicHost(url.hostname) ? 'high' : null;
    }
    // A web address is not a credential unless it carries a password.
    if (url && /^https?:$/.test(url.protocol) && url.password === '') return null;
    return 'high';
  }
  if (term === 'DATABASE_URL') return null;
  if (PLAIN_WORD_RE.test(value) && value.length <= MAX_PLAIN_WORD_CHARS) return 'low';
  return 'high';
}

interface Candidate {
  name: string;
  value: string;
  tier: Tier;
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
        const term = secretTerm(key);
        const tier = term === null ? null : classifyValue(value, term);
        if (tier !== null) out.push({ name: key, value, tier });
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

const isHex = (c: number) =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);

/** Index just past the line that starts at `pos` (the text length when it has no newline). */
function nextLine(text: string, pos: number): number {
  const eol = text.indexOf('\n', pos);
  return eol === -1 ? text.length : eol + 1;
}

/** Index after `bytes` UTF-8 bytes of `text` starting at `from`, or the text length when it ends first. */
function skipUtf8Bytes(text: string, from: number, bytes: number): number {
  let i = from;
  let counted = 0;
  while (i < text.length && counted < bytes) {
    const c = text.charCodeAt(i);
    if (c < 0x80) counted += 1;
    else if (c < 0x800) counted += 2;
    else if (c >= 0xd800 && c <= 0xdbff) {
      counted += 4;
      i += 1; // the low half of the pair
    } else counted += 3;
    i += 1;
  }
  return i;
}

/**
 * Walk the flight rows. A JSON row is `id:` plus JSON up to the next newline. A text row is
 * `id:T<hex length>,` followed by exactly that many UTF-8 BYTES and no newline, so the next row
 * starts right after them; its text is skipped, never read as rows. Anything else (module rows,
 * hints, rows with no valid header) is skipped to the next newline. Every step moves forward, so
 * the walk is linear.
 */
function readFlightRows(flight: string, budget: { nodes: number }, out: Candidate[]): void {
  const n = flight.length;
  let pos = 0;
  while (pos < n && budget.nodes > 0 && out.length < MAX_FINDINGS * 4) {
    let i = pos;
    while (i < n && i - pos <= 8 && isHex(flight.charCodeAt(i))) i += 1;
    if (i === pos || i - pos > 8 || flight.charCodeAt(i) !== 0x3a /* : */) {
      pos = nextLine(flight, pos);
      continue;
    }
    const kind = flight.charCodeAt(i + 1);
    if (kind === 0x54 /* T */) {
      let j = i + 2;
      let length = 0;
      while (j < n && j - i <= 10 && isHex(flight.charCodeAt(j))) {
        length = length * 16 + parseInt(flight[j], 16);
        j += 1;
      }
      if (j === i + 2 || j - i > 10 || flight.charCodeAt(j) !== 0x2c /* , */) {
        pos = nextLine(flight, pos);
        continue;
      }
      pos = skipUtf8Bytes(flight, j + 1, length);
      continue;
    }
    const eol = flight.indexOf('\n', i + 1);
    const end = eol === -1 ? n : eol;
    if (kind === 0x5b /* [ */ || kind === 0x7b /* { */) {
      collectCandidates(tryParse(flight.slice(i + 1, end)), budget, out);
    }
    pos = end + 1;
  }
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
  weak?: WeakNotes,
): ScanFinding[] {
  const input = html.length > MAX_INPUT_CHARS ? html.slice(0, MAX_INPUT_CHARS) : html;
  const candidates: Candidate[] = [];
  const budget = { nodes: MAX_NODES };

  const nextData = nextDataJson(input);
  if (nextData !== null) collectCandidates(tryParse(nextData), budget, candidates);

  if (input.includes('self.__next_f.push(')) {
    readFlightRows(flightText(input), budget, candidates);
  }

  const findings: ScanFinding[] = [];
  const seen = new Set<string>();
  for (const { name, value, tier } of candidates) {
    if (findings.length >= MAX_FINDINGS) break;
    const fp = fingerprint(value);
    if (reported.has(fp) || seen.has(`${name}:${fp}`)) continue;
    seen.add(`${name}:${fp}`);
    reported.add(fp);

    const severity = tier === 'low' ? PUBLIC_ENV_RULE.lowSeverity : PUBLIC_ENV_RULE.severity;
    if (weak) {
      const notes = weak.notes.get(fp);
      for (const note of notes ?? []) {
        if ((SEVERITY_RANK[severity] ?? 0) > (SEVERITY_RANK[note.severity] ?? 0)) {
          weak.superseded.add(note);
        }
      }
    }

    // Short values show less: nothing under 16 characters, 2 at each end under 24, else the usual 4.
    const visible = value.length >= 24 ? 4 : value.length >= 16 ? 2 : value.length;
    findings.push({
      id: randomUUID(),
      severity,
      category: 'secret',
      ruleId: PUBLIC_ENV_RULE.ruleId,
      title:
        tier === 'low'
          ? 'Secret-named public environment variable may have a value in the page'
          : 'Secret-named public environment variable has a value in the page',
      description:
        tier === 'low'
          ? "A variable with a public prefix and a secret-sounding name carries a plain-word value in the page's own data. It may be a secret or only a label. The prefix means the build tool sends it to every visitor. This check reads only the page's data (__NEXT_DATA__ and server component payloads); it cannot see names the bundler already inlined into scripts."
          : "A variable with a public prefix and a secret-sounding name carries a value in the page's own data. The prefix means the build tool sends it to every visitor. This check reads only the page's data (__NEXT_DATA__ and server component payloads); it cannot see names the bundler already inlined into scripts.",
      evidence: `Name: ${name}. Redacted preview: ${redactSecret(value, visible, visible)}`,
      location,
      remediation:
        tier === 'low'
          ? 'Check whether this value is a real secret or just a label. If it is a secret, rename the variable without the public prefix so it stays on the server, read it in server code only, and rotate the value.'
          : 'Rename it without the public prefix so it stays on the server, read it in server code only, and rotate the value, because it has already been served to every visitor.',
    });
  }
  return findings;
}
