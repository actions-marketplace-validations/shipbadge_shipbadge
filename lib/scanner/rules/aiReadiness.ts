import { randomUUID } from 'node:crypto';
import type {
  AiBotPolicy,
  AiCheckId,
  AiCheckStatus,
  AiReadinessCheck,
  AiReadinessSummary,
  ScanFinding,
} from '../types';
import { sanitizeEvidenceText } from '../redact';
import { parseRobotsGroups, robotsAllows, robotsSitemaps } from '../robotsText';
import { looksLikeHtml } from './paths';
import { redactKnownSecrets, scanTextForSecrets } from './secrets';

/**
 * AI-readiness ("agent exposure"): what AI agents can see on a site, and what they should not.
 * Seven passive checks, scored separately from the security score. Checks 2, 6 and 7 can also
 * produce security findings. This module never touches the network itself: the engine hands it a
 * `fetchProbe` that goes through the pinned safeFetch (SSRF guard, DNS pinning, size and time limits).
 */

/** What one probe GET returned. */
export interface AiProbeResponse {
  url: string;
  status: number;
  bodyText: string;
  contentType: string | null;
}

/** null = skipped (scan time budget spent); a rejected promise = network error. */
export type AiProbeFetch = (url: string, maxBytes: number) => Promise<AiProbeResponse | null>;

export interface AiReadinessInput {
  /** Origin the probes go to (scheme + host), without a trailing slash. */
  origin: string;
  mode: 'quick' | 'deep';
  /** HTML of the home page the engine already fetched. */
  pageHtml: string;
  /** robots.txt text the engine already fetched: undefined = unknown, null = the site has none. */
  robotsText: string | null | undefined;
  fetchProbe: AiProbeFetch;
}

export interface AiReadinessResult {
  summary: AiReadinessSummary;
  /** Security findings from checks 2, 6 and 7 (medium and above; a public schema is not a finding). */
  findings: ScanFinding[];
  /** Extra GET requests this run started. */
  probes: number;
}

/** Quick mode sends at most this many extra GETs. */
export const AI_QUICK_MAX_PROBES = 4;

/**
 * Quick mode's four GETs: /llms.txt (check 2), the sitemap (4), /openapi.json (6, the most common
 * schema path) and /.well-known/mcp.json (7, the most common agent manifest). Deep mode runs the
 * full lists below.
 */
export const AI_PATHS = {
  llms: ['/llms.txt'],
  llmsDeep: ['/llms-full.txt'],
  sitemapDefault: '/sitemap.xml',
  apiSchemaQuick: ['/openapi.json'],
  apiSchemaDeep: ['/openapi.json', '/swagger.json', '/v3/api-docs'],
  agentQuick: ['/.well-known/mcp.json'],
  agentDeep: [
    '/.well-known/mcp.json',
    '/.well-known/ai-plugin.json',
    '/.well-known/agent.json',
    '/.well-known/ai-catalog.json',
  ],
} as const;

const LLMS_MAX_BYTES = 64_000;
const SITEMAP_MAX_BYTES = 64 * 1024;
const JSON_MAX_BYTES = 256_000;

export const AI_BOTS = [
  'GPTBot',
  'OAI-SearchBot',
  'ClaudeBot',
  'PerplexityBot',
  'Google-Extended',
  'CCBot',
  '*',
] as const;

/** The bots whose explicit policy makes check 1 pass. */
const MAJOR_BOTS = ['GPTBot', 'ClaudeBot', 'PerplexityBot', 'Google-Extended'] as const;

/** Score weights per check (spec): 15, 15, 20, 10, 15, 10, 15. */
export const AI_WEIGHTS: Record<AiCheckId, number> = {
  crawler_policy: 15,
  llms_txt: 15,
  content_without_js: 20,
  sitemap: 10,
  structured_data: 15,
  api_schema: 10,
  agent_discovery: 15,
};

export const AI_LABELS: Record<AiCheckId, string> = {
  crawler_policy: 'AI crawler policy',
  llms_txt: 'llms.txt',
  content_without_js: 'Content visible without JavaScript',
  sitemap: 'sitemap.xml',
  structured_data: 'Structured data and description',
  api_schema: 'API schema exposure',
  agent_discovery: 'Agent discovery endpoints',
};

/** pass = full points, warn = half, fail = none; n/a checks are left out and the weights renormalized. */
export function scoreAiChecks(checks: Pick<AiReadinessCheck, 'id' | 'status'>[]): number {
  let earned = 0;
  let possible = 0;
  for (const c of checks) {
    if (c.status === 'n/a') continue;
    const w = AI_WEIGHTS[c.id];
    possible += w;
    earned += c.status === 'pass' ? w : c.status === 'warn' ? w / 2 : 0;
  }
  if (possible === 0) return 0;
  return Math.round((earned / possible) * 100);
}

const clip = (text: string, max = 200) => redactKnownSecrets(sanitizeEvidenceText(text, max));

function check(
  id: AiCheckId,
  status: AiCheckStatus,
  detail: string,
  evidence?: string,
): AiReadinessCheck {
  return {
    id,
    label: AI_LABELS[id],
    status,
    detail,
    ...(evidence ? { evidence: clip(evidence) } : {}),
  };
}

// ---------------------------------------------------------------------------------------------
// Probe plumbing

type Probe = { kind: 'ok'; res: AiProbeResponse } | { kind: 'skipped' } | { kind: 'error' };

const HTML_CT_RE = /\btext\/html\b/i;

/** A 2xx answer that is not an HTML page (an SPA serves index.html for every unknown path). */
function realBody(p: Probe): AiProbeResponse | null {
  if (p.kind !== 'ok') return null;
  const { res } = p;
  if (res.status < 200 || res.status >= 300) return null;
  if (looksLikeHtml(res.bodyText) || (res.contentType && HTML_CT_RE.test(res.contentType))) {
    return null;
  }
  return res;
}

function tryJson(text: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try {
    return { ok: true, value: JSON.parse(text.replace(/^﻿/, '')) };
  } catch (e) {
    return { ok: false, error: clip(e instanceof Error ? e.message : 'invalid JSON', 80) };
  }
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

// ---------------------------------------------------------------------------------------------
// Check 1: AI crawler policy

export interface BotPolicies {
  bots: Record<string, AiBotPolicy>;
  /** Bots that have a group of their own in robots.txt. */
  explicit: string[];
  /** The `*` group disallows `/`. */
  wildcardBlocks: boolean;
}

/**
 * Policy per bot for `/`. A bot with its own robots.txt group is allowed or blocked by that group;
 * a bot without one inherits a `*` group that blocks `/`, and is otherwise "unspecified" (no
 * explicit policy). `*` itself is "unspecified" when robots.txt has no `*` group.
 */
export function evaluateBotPolicies(robotsText: string | null | undefined): BotPolicies {
  const bots: Record<string, AiBotPolicy> = {};
  const explicit: string[] = [];
  const groups = robotsText ? parseRobotsGroups(robotsText) : [];
  const wildcardGroups = groups.filter((g) => g.agents.includes('*'));
  const wildcardRules = wildcardGroups.flatMap((g) => g.rules);
  const wildcardBlocks = wildcardGroups.length > 0 && !robotsAllows(wildcardRules, '/');

  for (const bot of AI_BOTS) {
    if (bot === '*') {
      bots[bot] =
        wildcardGroups.length === 0 ? 'unspecified' : wildcardBlocks ? 'blocked' : 'allowed';
      continue;
    }
    const own = groups.filter((g) => g.agents.includes(bot.toLowerCase()));
    if (own.length > 0) {
      explicit.push(bot);
      bots[bot] = robotsAllows(
        own.flatMap((g) => g.rules),
        '/',
      )
        ? 'allowed'
        : 'blocked';
    } else {
      bots[bot] = wildcardBlocks ? 'blocked' : 'unspecified';
    }
  }
  return { bots, explicit, wildcardBlocks };
}

function checkCrawlerPolicy(robotsText: string | null | undefined): {
  check: AiReadinessCheck;
  bots: Record<string, AiBotPolicy>;
} {
  const { bots, explicit, wildcardBlocks } = evaluateBotPolicies(robotsText);
  const blocked = AI_BOTS.filter((b) => b !== '*' && bots[b] === 'blocked');
  const summary = AI_BOTS.filter((b) => b !== '*')
    .map((b) => `${b} ${bots[b]}`)
    .join(', ');

  if (robotsText === undefined || robotsText === null || explicit.length === 0) {
    if (wildcardBlocks) {
      return {
        bots,
        check: check(
          'crawler_policy',
          'pass',
          'robots.txt blocks all crawlers, AI bots included. Blocking is a valid choice.',
          summary,
        ),
      };
    }
    return {
      bots,
      check: check(
        'crawler_policy',
        'warn',
        robotsText === undefined
          ? 'robots.txt could not be fetched in time, so every AI bot shows as unspecified. Try again.'
          : robotsText
            ? 'robots.txt does not name any AI crawler, so every AI bot is unspecified. Say what you allow or block.'
            : 'No robots.txt was found, so every AI bot is unspecified. Add one that says what you allow or block.',
        summary,
      ),
    };
  }

  const missingMajor = MAJOR_BOTS.filter((b) => !explicit.includes(b));
  if (missingMajor.length === 0) {
    return {
      bots,
      check: check(
        'crawler_policy',
        'pass',
        blocked.length > 0
          ? `Explicit policy for the major AI bots; ${blocked.length} blocked. Blocking is a valid choice.`
          : 'Explicit policy for the major AI bots.',
        summary,
      ),
    };
  }
  return {
    bots,
    check: check(
      'crawler_policy',
      'warn',
      `No explicit policy for ${missingMajor.join(', ')}. Name every major AI bot so the choice is clear.`,
      summary,
    ),
  };
}

// ---------------------------------------------------------------------------------------------
// Check 2: llms.txt

/**
 * Obviously private areas, at the ROOT of the scanned site only: /admin, /internal, /dashboard,
 * /.env, /.git, /api/internal and the like. Nested docs paths (/docs/api/admin/) and links to other
 * hosts (github.com/acme/sdk/tree/main/internal/, vercel.com/dashboard) do not count.
 */
const PRIVATE_ROOT_PATH_RE =
  /^\/(?:admin|administrator|api\/internal|internal|private|dashboard|console|backoffice|debug|backups?|secrets?|phpmyadmin|\.env[\w.]*|\.git)(?:\/|$)/i;

// Bounded quantifiers keep these linear on hostile text ("](/](/](/..." and the like).
const URL_IN_TEXT_RE = /https?:\/\/[^\s<>()\[\]"'`]{1,500}|\]\((\/[^)\s]{0,500})\)/g;

/** Same-origin private root paths linked from an llms.txt (paths only, deduped, no query strings). */
export function privatePathsInLlms(body: string, origin: string): string[] {
  const found = new Set<string>();
  const text = body.slice(0, LLMS_MAX_BYTES);
  const re = new RegExp(URL_IN_TEXT_RE.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const raw = m[1] ?? m[0];
    try {
      const u = new URL(raw, origin);
      if (u.origin !== new URL(origin).origin) continue;
      if (PRIVATE_ROOT_PATH_RE.test(u.pathname)) found.add(u.pathname);
    } catch {
      /* not a URL */
    }
  }
  return [...found];
}

/** Secrets in llms.txt, ignoring public client identifiers (those are not secrets). */
function tokenLikeStrings(body: string, url: string): ScanFinding[] {
  return scanTextForSecrets(body, url).filter(
    (f) => f.ruleId !== 'secret.public_client_identifier' && f.severity !== 'info',
  );
}

function checkLlmsTxt(
  probes: Probe[],
  origin: string,
): { check: AiReadinessCheck; findings: ScanFinding[] } {
  const [main, ...rest] = probes;
  if (main.kind === 'skipped') {
    return {
      findings: [],
      check: check(
        'llms_txt',
        'n/a',
        'Skipped: the scan time limit was reached before this probe.',
      ),
    };
  }
  const real = realBody(main);
  const extras = rest.map(realBody).filter((r): r is AiProbeResponse => r !== null);

  // Security first: a private path or a token-like string in any llms file is a medium finding.
  const leaks: { url: string; paths: string[]; tokens: number }[] = [];
  // Secrets keep their own severity (critical/high for a live key); the evidence is already redacted.
  const secrets: ScanFinding[] = [];
  for (const r of [real, ...extras]) {
    if (!r) continue;
    const paths = privatePathsInLlms(r.bodyText, origin);
    const secretFindings = tokenLikeStrings(r.bodyText, r.url);
    const tokens = secretFindings.length;
    secrets.push(...secretFindings);
    if (paths.length > 0 || tokens > 0) leaks.push({ url: r.url, paths, tokens });
  }
  if (leaks.length > 0) {
    const paths = [...new Set(leaks.flatMap((l) => l.paths))];
    const tokens = leaks.reduce((n, l) => n + l.tokens, 0);
    const parts = [
      paths.length > 0
        ? `links to private paths (${paths.slice(0, 5).join(', ')}${paths.length > 5 ? `, +${paths.length - 5} more` : ''})`
        : '',
      tokens > 0 ? `${tokens} token-like string${tokens === 1 ? '' : 's'} (values hidden)` : '',
    ].filter(Boolean);
    const evidence = clip(`${leaks[0].url}: ${parts.join('; ')}`, 280);
    const finding: ScanFinding = {
      id: randomUUID(),
      severity: 'medium',
      category: 'info_disclosure',
      ruleId: 'ai.llms_txt_exposes_private',
      title: 'llms.txt points AI agents at private areas',
      description:
        'llms.txt is written for AI agents and is public. It links to private paths or contains a token-like string, which invites agents to those areas or leaks a credential.',
      evidence,
      location: leaks[0].url,
      remediation:
        'Remove private paths and tokens from llms.txt and llms-full.txt. List only public pages and docs, and rotate any token that was published.',
    };
    return {
      findings: [finding, ...secrets],
      check: check(
        'llms_txt',
        'fail',
        'llms.txt exposes private paths or token-like strings. Remove them (also a security finding).',
        parts.join('; '),
      ),
    };
  }

  if (!real) {
    return {
      findings: [],
      check: check(
        'llms_txt',
        'warn',
        'No llms.txt found. A short markdown file at /llms.txt tells AI agents what your site is and where the docs are.',
        main.kind === 'ok' ? `GET /llms.txt: HTTP ${main.res.status}` : 'GET /llms.txt: no answer',
      ),
    };
  }
  const body = real.bodyText;
  const hasH1 = /^#\s+\S/m.test(body);
  const hasLinks =
    /\[[^\]]{1,200}\]\([^)\s]{1,500}\)/.test(body) || /https?:\/\/\S{1,500}/.test(body);
  const ct = real.contentType?.split(';')[0].trim() || 'unknown type';
  if (hasH1 && hasLinks) {
    return {
      findings: [],
      check: check(
        'llms_txt',
        'pass',
        'llms.txt is present with a title and links.',
        `${ct}, ${body.length} bytes`,
      ),
    };
  }
  return {
    findings: [],
    check: check(
      'llms_txt',
      'warn',
      `llms.txt is present but ${!hasH1 ? 'has no # title line' : 'has no links'}. Start with "# Your site" and add links.`,
      `${ct}, ${body.length} bytes`,
    ),
  };
}

// ---------------------------------------------------------------------------------------------
// Check 3: content visible without JavaScript

/** Most HTML the rule looks at; a hostile page cannot make its regexes and scans run long. */
export const AI_HTML_CAP = 256 * 1024;
const EMPTY_ROOT_SCAN_CAP = 200 * 1024;

/** Remove `<!-- ... -->` with an indexOf loop (linear; an unclosed comment drops the rest). */
export function stripHtmlComments(html: string): string {
  if (!html.includes('<!--')) return html;
  const out: string[] = [];
  let i = 0;
  while (i < html.length) {
    const start = html.indexOf('<!--', i);
    if (start < 0) {
      out.push(html.slice(i));
      break;
    }
    out.push(html.slice(i, start));
    const end = html.indexOf('-->', start + 4);
    if (end < 0) break;
    i = end + 3;
  }
  return out.join('');
}

// Non-nested and bounded: after comments are stripped, an empty root is `<div id="root"></div>`.
const EMPTY_ROOT_RE =
  /<div\b[^>]{0,300}?\bid\s*=\s*["'](?:root|app|__next|__nuxt|___gatsby)["'][^>]{0,300}>\s{0,200}<\/div>/i;

export function hasEmptyAppRoot(html: string): boolean {
  return EMPTY_ROOT_RE.test(stripHtmlComments(html.slice(0, EMPTY_ROOT_SCAN_CAP)));
}

/** Elements whose content is never visible text. */
const RAW_ELEMENTS = new Set(['script', 'style', 'noscript', 'template', 'svg', 'head']);

/**
 * Visible text of an HTML document: scripts, styles, noscript, templates, svg, head and comments
 * removed. One linear pass (indexOf jumps, no backtracking regexes), so hostile markup cannot
 * make it slow.
 */
export function visibleText(input: string): string {
  const html = input.slice(0, AI_HTML_CAP);
  const lower = html.toLowerCase();
  const n = html.length;
  const out: string[] = [];
  let i = 0;
  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt < 0) {
      out.push(html.slice(i));
      break;
    }
    out.push(html.slice(i, lt));
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      out.push(' ');
      i = end < 0 ? n : end + 3;
      continue;
    }
    const m = /^<(\/?)([a-z][a-z0-9-]{0,30})/.exec(lower.slice(lt, lt + 40));
    if (!m) {
      out.push('<');
      i = lt + 1;
      continue;
    }
    const gt = html.indexOf('>', lt);
    if (gt < 0) break;
    out.push(' ');
    i = gt + 1;
    const selfClosing = html[gt - 1] === '/';
    if (!m[1] && !selfClosing && RAW_ELEMENTS.has(m[2])) {
      const close = lower.indexOf(`</${m[2]}`, i);
      if (close < 0) break;
      const closeGt = html.indexOf('>', close);
      i = closeGt < 0 ? n : closeGt + 1;
    }
  }
  const t = out
    .join('')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;|&gt;|&quot;|&#39;/gi, ' ');
  return t.replace(/\s+/g, ' ').trim();
}

export function countWords(text: string): number {
  return text.split(' ').filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
}

function checkContentWithoutJs(pageHtml: string): AiReadinessCheck {
  const words = countWords(visibleText(pageHtml));
  const emptyRoot = hasEmptyAppRoot(pageHtml);
  const evidence = `${words} visible words${emptyRoot ? '; empty app root element' : ''}`;
  if (words >= 200 || (words >= 50 && !emptyRoot)) {
    return check(
      'content_without_js',
      'pass',
      'The home page has readable text in its HTML, so crawlers that do not run JavaScript can read it.',
      evidence,
    );
  }
  return check(
    'content_without_js',
    'warn',
    emptyRoot
      ? 'The home page is an empty app shell: AI crawlers that do not run JavaScript see an empty page. Prerender or server-render it.'
      : 'The home page has very little text in its HTML (under 50 words). AI crawlers that do not run JavaScript see almost nothing.',
    evidence,
  );
}

// ---------------------------------------------------------------------------------------------
// Check 4: sitemap.xml

/** Sitemap URL from robots.txt (same host only), else /sitemap.xml. */
export function sitemapUrl(origin: string, robotsText: string | null | undefined): string {
  if (robotsText) {
    for (const raw of robotsSitemaps(robotsText)) {
      try {
        const u = new URL(raw, origin);
        if (u.host === new URL(origin).host && /^https?:$/.test(u.protocol)) return u.toString();
      } catch {
        /* skip */
      }
    }
  }
  return new URL(AI_PATHS.sitemapDefault, origin).toString();
}

function checkSitemap(p: Probe, fromRobots: boolean): AiReadinessCheck {
  if (p.kind === 'skipped') {
    return check('sitemap', 'n/a', 'Skipped: the scan time limit was reached before this probe.');
  }
  const real = realBody(p);
  if (!real) {
    return check(
      'sitemap',
      'warn',
      `No sitemap found${fromRobots ? ' at the URL robots.txt lists' : ' at /sitemap.xml'}. A sitemap helps crawlers find every page.`,
      p.kind === 'ok' ? `HTTP ${p.res.status}` : 'no answer',
    );
  }
  // Only the first 64 KB was read: enough to see the root element and count the first entries.
  const head = real.bodyText.slice(0, SITEMAP_MAX_BYTES);
  const isXml = /<urlset\b|<sitemapindex\b/i.test(head);
  const locs = (head.match(/<loc>\s*[^<\s][^<]*<\/loc>/gi) ?? []).length;
  if (isXml && locs >= 1) {
    return check(
      'sitemap',
      'pass',
      `Valid sitemap with ${locs}${head.length >= SITEMAP_MAX_BYTES ? '+' : ''} URL${locs === 1 ? '' : 's'} in the first 64 KB.`,
      real.url,
    );
  }
  return check(
    'sitemap',
    'warn',
    isXml
      ? 'The sitemap has no <loc> entries.'
      : 'The sitemap URL answers, but not with sitemap XML (no <urlset> or <sitemapindex>).',
    real.url,
  );
}

// ---------------------------------------------------------------------------------------------
// Check 5: structured data and description

const MAX_TAG_LENGTH = 2048;

function attrs(tag: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (tag.length > MAX_TAG_LENGTH) return out;
  const re =
    /([a-zA-Z_:][\w:.-]{0,60})\s{0,20}=\s{0,20}(?:"([^"]{0,2000})"|'([^']{0,2000})'|([^\s"'>]{1,2000}))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(tag)) !== null) out[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
  return out;
}

/**
 * Start-tag text (`<meta ...>`) of every `<name` in `html`, found with indexOf only. Tags longer
 * than MAX_TAG_LENGTH or with no closing `>` are skipped; the next `>` is remembered so many
 * unclosed tags cost one scan, not one each.
 */
function startTags(html: string, lower: string, name: string, limit = 400): string[] {
  const out: string[] = [];
  const needle = `<${name}`;
  let from = 0;
  let gt = -1;
  while (out.length < limit) {
    const start = lower.indexOf(needle, from);
    if (start < 0) break;
    from = start + needle.length;
    const after = lower.charCodeAt(from);
    // `<meta` must be followed by whitespace, `/` or `>`; not `<metadata`.
    if (!(
      after === 32 ||
      after === 9 ||
      after === 10 ||
      after === 13 ||
      after === 47 ||
      after === 62
    ))
      continue;
    if (gt < start) {
      gt = html.indexOf('>', start);
      if (gt < 0) break;
    }
    if (gt - start <= MAX_TAG_LENGTH) out.push(html.slice(start, gt + 1));
  }
  return out;
}

/** Bodies of `<script type="application/ld+json">` blocks (at most 20, each at most 128 KB). */
function jsonLdScripts(html: string, lower: string): string[] {
  const out: string[] = [];
  let from = 0;
  while (out.length < 20) {
    const start = lower.indexOf('<script', from);
    if (start < 0) break;
    const gt = html.indexOf('>', start);
    if (gt < 0) break;
    const close = lower.indexOf('</script', gt);
    from = close < 0 ? gt + 1 : close + 8;
    if (gt - start > MAX_TAG_LENGTH) continue;
    if (!/^application\/ld\+json$/i.test(attrs(html.slice(start, gt + 1)).type ?? '')) continue;
    out.push(html.slice(gt + 1, close < 0 ? html.length : close).slice(0, 128 * 1024));
  }
  return out;
}

function collectTypes(node: unknown, out: Set<string>, depth = 0): void {
  if (depth > 6) return;
  if (Array.isArray(node)) {
    for (const n of node) collectTypes(n, out, depth + 1);
    return;
  }
  if (!isObject(node)) return;
  const t = node['@type'];
  if (typeof t === 'string') out.add(t);
  else if (Array.isArray(t)) for (const x of t) if (typeof x === 'string') out.add(x);
  if (node['@graph']) collectTypes(node['@graph'], out, depth + 1);
}

export interface PageMeta {
  jsonLdBlocks: number;
  jsonLdTypes: string[];
  jsonLdErrors: string[];
  description: boolean;
  canonical: boolean;
  ogTitle: boolean;
  ogDescription: boolean;
}

export function readPageMeta(input: string): PageMeta {
  const html = input.slice(0, AI_HTML_CAP);
  const lower = html.toLowerCase();
  const types = new Set<string>();
  const errors: string[] = [];
  let blocks = 0;
  for (const body of jsonLdScripts(html, lower)) {
    blocks += 1;
    const parsed = tryJson(body);
    if (parsed.ok) collectTypes(parsed.value, types);
    else errors.push(parsed.error);
  }

  let description = false;
  let ogTitle = false;
  let ogDescription = false;
  for (const tag of startTags(html, lower, 'meta')) {
    const a = attrs(tag);
    const key = (a.name ?? a.property ?? '').toLowerCase();
    const filled = (a.content ?? '').trim().length > 0;
    if (key === 'description' && filled) description = true;
    if (key === 'og:title' && filled) ogTitle = true;
    if (key === 'og:description' && filled) ogDescription = true;
  }
  let canonical = false;
  for (const tag of startTags(html, lower, 'link')) {
    const a = attrs(tag);
    if (/\bcanonical\b/i.test(a.rel ?? '') && (a.href ?? '').trim()) canonical = true;
  }
  return {
    jsonLdBlocks: blocks,
    jsonLdTypes: [...types],
    jsonLdErrors: errors,
    description,
    canonical,
    ogTitle,
    ogDescription,
  };
}

function checkStructuredData(html: string): AiReadinessCheck {
  const meta = readPageMeta(html);
  const og = [meta.ogTitle && 'og:title', meta.ogDescription && 'og:description'].filter(Boolean);
  const evidence = [
    `JSON-LD blocks: ${meta.jsonLdBlocks}${meta.jsonLdTypes.length ? ` (${meta.jsonLdTypes.slice(0, 6).join(', ')})` : ''}`,
    `description: ${meta.description ? 'yes' : 'no'}`,
    `canonical: ${meta.canonical ? 'yes' : 'no'}`,
    `og: ${og.length ? og.join(', ') : 'none'}`,
  ].join('; ');

  if (meta.jsonLdErrors.length > 0) {
    return check(
      'structured_data',
      'warn',
      `A JSON-LD block is not valid JSON (${meta.jsonLdErrors[0]}). Fix it so agents can read it.`,
      evidence,
    );
  }
  const missing = [
    meta.jsonLdBlocks === 0 && 'JSON-LD',
    !meta.description && 'meta description',
    !meta.canonical && 'canonical link',
  ].filter(Boolean) as string[];
  if (missing.length === 0) {
    return check(
      'structured_data',
      'pass',
      'Valid JSON-LD, a meta description and a canonical link are present.',
      evidence,
    );
  }
  return check('structured_data', 'warn', `Missing: ${missing.join(', ')}.`, evidence);
}

// ---------------------------------------------------------------------------------------------
// Check 6: API schema exposure

const ADMIN_PATH_RE =
  /(?:^|\/)(?:admin|administrator|internal|private|debug|superuser|backoffice)(?:\/|$|\{|-|_)/i;
const WRITE_METHODS = ['post', 'put', 'patch', 'delete'] as const;

export interface SchemaAnalysis {
  title: string;
  version: 'openapi' | 'swagger';
  pathCount: number;
  adminRoutes: string[];
  unprotectedWrites: string[];
  /** Top-level `security: []`: the API says it is intentionally public. */
  intentionallyPublic: boolean;
}

export function analyzeApiSchema(doc: unknown): SchemaAnalysis | null {
  if (!isObject(doc) || !isObject(doc.paths)) return null;
  const kind =
    typeof doc.openapi === 'string'
      ? 'openapi'
      : typeof doc.swagger === 'string'
        ? 'swagger'
        : null;
  if (!kind) return null;
  const topSecurity = doc.security;
  const intentionallyPublic = Array.isArray(topSecurity) && topSecurity.length === 0;
  const adminRoutes: string[] = [];
  const unprotectedWrites: string[] = [];

  for (const [path, item] of Object.entries(doc.paths)) {
    if (!isObject(item)) continue;
    let adminTagged = false;
    for (const method of [...WRITE_METHODS, 'get', 'head', 'options'] as const) {
      const op = item[method];
      if (!isObject(op)) continue;
      const tags = Array.isArray(op.tags) ? op.tags.map((t) => String(t).toLowerCase()) : [];
      if (op['x-internal'] === true || tags.some((t) => t === 'admin' || t === 'internal'))
        adminTagged = true;
      if ((WRITE_METHODS as readonly string[]).includes(method)) {
        // Effective security: the operation's own list wins; an explicit [] means public on purpose.
        const effective = op.security !== undefined ? op.security : topSecurity;
        const secured = Array.isArray(effective) && effective.length > 0;
        const explicitPublic = Array.isArray(effective) && effective.length === 0;
        if (!secured && !explicitPublic) unprotectedWrites.push(`${method.toUpperCase()} ${path}`);
      }
    }
    if (ADMIN_PATH_RE.test(path) || adminTagged) adminRoutes.push(path);
  }
  const info = isObject(doc.info) ? doc.info : {};
  return {
    title:
      typeof info.title === 'string' ? clip(info.title.replace(/\s+/g, ' ').trim(), 60) : 'API',
    version: kind,
    pathCount: Object.keys(doc.paths).length,
    adminRoutes,
    unprotectedWrites,
    intentionallyPublic,
  };
}

function checkApiSchema(probes: Probe[]): { check: AiReadinessCheck; findings: ScanFinding[] } {
  if (probes.every((p) => p.kind === 'skipped')) {
    return {
      findings: [],
      check: check(
        'api_schema',
        'n/a',
        'Skipped: the scan time limit was reached before this probe.',
      ),
    };
  }
  for (const p of probes) {
    const real = realBody(p);
    if (!real) continue;
    const parsed = tryJson(real.bodyText);
    if (!parsed.ok) continue;
    const a = analyzeApiSchema(parsed.value);
    if (!a) continue;

    const evidenceBase = `${real.url}: ${a.version} schema "${a.title}", ${a.pathCount} path${a.pathCount === 1 ? '' : 's'}`;
    if (a.adminRoutes.length > 0) {
      const shown = a.adminRoutes.slice(0, 5).join(', ');
      return {
        check: check(
          'api_schema',
          'warn',
          'The public API schema lists admin or internal routes. Remove them from the public schema.',
          `${evidenceBase}; admin/internal: ${shown}${a.adminRoutes.length > 5 ? `, +${a.adminRoutes.length - 5} more` : ''}`,
        ),
        findings: [
          {
            id: randomUUID(),
            severity: 'medium',
            category: 'info_disclosure',
            ruleId: 'ai.api_schema_internal_routes',
            title: 'Public API schema lists admin or internal routes',
            description:
              'The OpenAPI or Swagger document is public and describes admin or internal routes, which hands attackers and AI agents a map of them.',
            evidence: clip(`${evidenceBase}; admin/internal: ${shown}`, 280),
            location: real.url,
            remediation:
              'Serve a public schema that lists only public endpoints, and put the admin schema behind authentication.',
          },
        ],
      };
    }
    if (a.unprotectedWrites.length > 0) {
      const shown = a.unprotectedWrites.slice(0, 5).join(', ');
      return {
        check: check(
          'api_schema',
          'warn',
          'The public API schema has write operations with no security scheme. Declare auth, or mark them public on purpose with security: [].',
          `${evidenceBase}; no security: ${shown}`,
        ),
        findings: [
          {
            id: randomUUID(),
            severity: 'medium',
            category: 'info_disclosure',
            ruleId: 'ai.api_schema_unprotected_writes',
            title: 'Public API schema has write operations without a security scheme',
            description:
              'Write operations (POST, PUT, PATCH, DELETE) in the public schema declare no authentication, so agents and attackers will treat them as open.',
            evidence: clip(`${evidenceBase}; no security: ${shown}`, 280),
            location: real.url,
            remediation:
              'Declare a security scheme for each write operation. If an endpoint is open on purpose, say so with security: [] on the operation or the document.',
          },
        ],
      };
    }
    return {
      findings: [],
      check: check(
        'api_schema',
        'pass',
        a.intentionallyPublic
          ? 'A public API schema that says it is intentionally public (security: []). Good for agents.'
          : 'A public API schema agents can read. Nothing sensitive in it.',
        evidenceBase,
      ),
    };
  }
  return {
    findings: [],
    check: check('api_schema', 'n/a', 'No public API schema found, so this does not apply.'),
  };
}

// ---------------------------------------------------------------------------------------------
// Check 7: agent discovery endpoints

const AUTH_KEYS = [
  'auth',
  'authentication',
  'authorization',
  'authorization_servers',
  'oauth',
  'oauth2',
  'requiresAuth',
  'auth_required',
  'security',
  'securitySchemes',
  'authSchemes',
];
const IDENTIFYING_KEYS = [
  'name',
  'name_for_model',
  'schema_version',
  'tools',
  'servers',
  'endpoint',
  'url',
  'capabilities',
  'skills',
  'protocolVersion',
  'api',
  // MCP Server Card (remotes) and AI Catalog (entries), deep scans only.
  'remotes',
  'entries',
];

export interface ManifestAnalysis {
  valid: boolean;
  toolCount: number;
  authDeclared: boolean;
  /**
   * The manifest says in so many words that it is public by design (auth type or scheme "none" or
   * "anonymous", `required: false`, `requiresAuth: false`, `security: []`). Like `security: []` in an
   * OpenAPI schema (check 6), that is a decision, not an omission. Any site gets the same treatment.
   */
  publicDeclared: boolean;
}

const PUBLIC_WORDS = new Set(['none', 'anonymous', 'public', 'open', 'no']);
const isPublicWord = (v: unknown) =>
  typeof v === 'string' && PUBLIC_WORDS.has(v.trim().toLowerCase());

/** One auth value that says, in so many words, that no authentication is needed. */
function isPublicValue(v: unknown): boolean {
  if (v === false || isPublicWord(v)) return true;
  if (!isObject(v)) return false;
  if (['type', 'scheme', 'mode', 'method', 'kind'].some((f) => isPublicWord(v[f]))) return true;
  return v.required === false || v.requiresAuth === false;
}

/** An explicit, positive statement that no authentication is needed. Silence never counts. */
function declaresPublic(doc: Record<string, unknown>): boolean {
  if (
    ['auth', 'authentication', 'authorization', 'oauth', 'oauth2'].some((k) =>
      isPublicValue(doc[k]),
    )
  ) {
    return true;
  }
  if (['requiresAuth', 'auth_required', 'authRequired'].some((k) => doc[k] === false)) return true;
  return Array.isArray(doc.security) && doc.security.length === 0;
}

export function analyzeAgentManifest(doc: unknown): ManifestAnalysis {
  if (!isObject(doc) || Object.keys(doc).length === 0) {
    return { valid: false, toolCount: 0, authDeclared: false, publicDeclared: false };
  }
  const tools = Array.isArray(doc.tools)
    ? doc.tools.length
    : isObject(doc.capabilities) && Array.isArray(doc.capabilities.tools)
      ? doc.capabilities.tools.length
      : 0;
  const authValue = (v: unknown) =>
    v !== undefined &&
    v !== null &&
    v !== false &&
    !isPublicValue(v) &&
    !(isObject(v) && Object.keys(v).length === 0) &&
    !(Array.isArray(v) && v.length === 0);
  const authDeclared = AUTH_KEYS.some((k) => authValue(doc[k]));
  return {
    valid: IDENTIFYING_KEYS.some((k) => k in doc),
    toolCount: tools,
    authDeclared,
    publicDeclared: !authDeclared && declaresPublic(doc),
  };
}

function checkAgentDiscovery(probes: { path: string; probe: Probe }[]): {
  check: AiReadinessCheck;
  findings: ScanFinding[];
} {
  if (probes.every((p) => p.probe.kind === 'skipped')) {
    return {
      findings: [],
      check: check(
        'agent_discovery',
        'n/a',
        'Skipped: the scan time limit was reached before this probe.',
      ),
    };
  }
  const found: { path: string; url: string; analysis: ManifestAnalysis | null; error?: string }[] =
    [];
  for (const { path, probe } of probes) {
    const real = realBody(probe);
    if (!real) continue;
    const parsed = tryJson(real.bodyText);
    found.push(
      parsed.ok
        ? { path, url: real.url, analysis: analyzeAgentManifest(parsed.value) }
        : { path, url: real.url, analysis: null, error: parsed.error },
    );
  }
  if (found.length === 0) {
    return {
      findings: [],
      check: check(
        'agent_discovery',
        'n/a',
        'No agent discovery endpoints found, so this does not apply.',
      ),
    };
  }

  const findings: ScanFinding[] = [];
  for (const f of found) {
    if (
      f.analysis &&
      f.analysis.toolCount > 0 &&
      !f.analysis.authDeclared &&
      !f.analysis.publicDeclared
    ) {
      findings.push({
        id: randomUUID(),
        severity: 'medium',
        category: 'misconfig',
        ruleId: 'ai.agent_manifest_no_auth',
        title: 'Agent manifest advertises tools with no authentication',
        description:
          'A public agent or MCP manifest lists tools and declares no authentication, so any AI agent that finds it may try to call them. Deploylens does not check whether the endpoint actually serves the tools, so this is medium, not high.',
        evidence: clip(
          `${f.url}: ${f.analysis.toolCount} tool${f.analysis.toolCount === 1 ? '' : 's'} listed, no auth declared`,
          280,
        ),
        location: f.url,
        remediation:
          'Declare how agents authenticate (OAuth, API key or similar) in the manifest and enforce it on the endpoint, or remove the tools from the public manifest.',
      });
    }
  }
  const paths = found.map((f) => f.path).join(', ');
  if (findings.length > 0) {
    return {
      findings,
      check: check(
        'agent_discovery',
        'warn',
        'An agent manifest lists tools without declaring authentication (also a security finding).',
        paths,
      ),
    };
  }
  const bad = found.find((f) => !f.analysis || !f.analysis.valid);
  if (bad) {
    return {
      findings: [],
      check: check(
        'agent_discovery',
        'warn',
        bad.analysis
          ? `${bad.path} is JSON but does not look like an agent manifest.`
          : `${bad.path} is not valid JSON (${bad.error}).`,
        paths,
      ),
    };
  }
  const publicByDesign = found.some((f) => f.analysis?.toolCount && f.analysis.publicDeclared);
  return {
    findings: [],
    check: check(
      'agent_discovery',
      'pass',
      publicByDesign
        ? 'Valid agent discovery document found. It lists tools and says plainly that no authentication is required, so this is treated as a decision, not a finding (Deploylens does not test whether the endpoint is rate limited).'
        : 'Valid agent discovery document found.',
      paths,
    ),
  };
}

// ---------------------------------------------------------------------------------------------
// Orchestration

/**
 * Run the seven checks. Quick mode sends AI_QUICK_MAX_PROBES GETs at most, in parallel; deep mode
 * runs every path. Robots.txt and the home page HTML come from the engine (no refetch).
 */
export async function runAiReadiness(input: AiReadinessInput): Promise<AiReadinessResult> {
  const { origin, mode, robotsText, fetchProbe } = input;
  const pageHtml = input.pageHtml.slice(0, AI_HTML_CAP);
  const deep = mode === 'deep';
  let probes = 0;

  const run = async (url: string, maxBytes: number): Promise<Probe> => {
    probes += 1;
    try {
      const res = await fetchProbe(url, maxBytes);
      return res ? { kind: 'ok', res } : { kind: 'skipped' };
    } catch {
      return { kind: 'error' };
    }
  };
  const at = (path: string) => new URL(path, origin).toString();

  const llmsPaths = deep ? [...AI_PATHS.llms, ...AI_PATHS.llmsDeep] : [...AI_PATHS.llms];
  const apiPaths = deep ? AI_PATHS.apiSchemaDeep : AI_PATHS.apiSchemaQuick;
  const agentPaths = deep ? AI_PATHS.agentDeep : AI_PATHS.agentQuick;
  const smUrl = sitemapUrl(origin, robotsText);
  const smFromRobots = new URL(smUrl).pathname !== AI_PATHS.sitemapDefault;

  const [llms, sitemap, api, agent] = await Promise.all([
    Promise.all(llmsPaths.map((p) => run(at(p), LLMS_MAX_BYTES))),
    run(smUrl, SITEMAP_MAX_BYTES),
    Promise.all(apiPaths.map((p) => run(at(p), JSON_MAX_BYTES))),
    Promise.all(
      agentPaths.map(async (path) => ({ path, probe: await run(at(path), JSON_MAX_BYTES) })),
    ),
  ]);

  const policy = checkCrawlerPolicy(robotsText);
  const llmsResult = checkLlmsTxt(llms, origin);
  const apiResult = checkApiSchema(api);
  const agentResult = checkAgentDiscovery(agent);

  const checks: AiReadinessCheck[] = [
    policy.check,
    llmsResult.check,
    checkContentWithoutJs(pageHtml),
    checkSitemap(sitemap, smFromRobots),
    checkStructuredData(pageHtml),
    apiResult.check,
    agentResult.check,
  ];

  return {
    summary: { score: scoreAiChecks(checks), checks, bots: policy.bots },
    findings: [...llmsResult.findings, ...apiResult.findings, ...agentResult.findings],
    probes,
  };
}
