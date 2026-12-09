import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { extractTags, type HtmlTag } from './htmlTags';

export const MIXED_CONTENT_RULES = {
  active: { ruleId: 'mixed.active', severity: 'medium' },
  form: { ruleId: 'mixed.form_action', severity: 'medium' },
  passive: { ruleId: 'mixed.passive', severity: 'low' },
} as const;

const TAGS: ReadonlySet<string> = new Set([
  'script',
  'link',
  'iframe',
  'embed',
  'object',
  'img',
  'audio',
  'video',
  'source',
  'form',
]);
const MAX_URLS_SHOWN = 5;
const INSECURE_RE = /^\s*http:\/\//i;

/** An address without query or fragment (they may carry tokens), capped for evidence. */
function shown(raw: string): string {
  const clean = raw.trim().split(/[?#]/, 1)[0];
  return clean.length > 120 ? `${clean.slice(0, 117)}...` : clean;
}

type Kind = 'active' | 'form' | 'passive';

function classify(tag: HtmlTag): { kind: Kind; url: string } | null {
  const a = tag.attrs;
  switch (tag.name) {
    case 'script':
    case 'iframe':
    case 'embed':
      return a.src !== undefined && INSECURE_RE.test(a.src) ? { kind: 'active', url: a.src } : null;
    case 'object':
      return a.data !== undefined && INSECURE_RE.test(a.data)
        ? { kind: 'active', url: a.data }
        : null;
    case 'link': {
      // Only resources the browser loads and applies; canonical, alternate and similar are just hints.
      const rel = (a.rel ?? '').toLowerCase();
      const loads = /(?:^|\s)(?:stylesheet|preload|modulepreload|prefetch)(?:\s|$)/.test(rel);
      return loads && a.href !== undefined && INSECURE_RE.test(a.href)
        ? { kind: 'active', url: a.href }
        : null;
    }
    case 'form':
      return a.action !== undefined && INSECURE_RE.test(a.action)
        ? { kind: 'form', url: a.action }
        : null;
    case 'img':
    case 'audio':
    case 'video':
    case 'source':
      return a.src !== undefined && INSECURE_RE.test(a.src)
        ? { kind: 'passive', url: a.src }
        : null;
    default:
      return null;
  }
}

/**
 * Mixed content on an https page, read from the HTML already fetched (no request). http:// scripts,
 * stylesheets, iframes and embeds are active mixed content (medium: a network attacker can rewrite
 * the page); a form that posts to http:// sends what the visitor types in the clear (medium);
 * http:// images and media are passive (low). One finding per class. `srcset`, CSS `url()` and
 * resources added by JavaScript are not inspected.
 */
export function analyzeMixedContent(
  html: string,
  pageUrl: string,
  isHttps: boolean,
): ScanFinding[] {
  if (!isHttps) return []; // a plain-http page is already reported as not served over HTTPS
  const buckets: Record<Kind, string[]> = { active: [], form: [], passive: [] };
  for (const tag of extractTags(html, TAGS)) {
    const hit = classify(tag);
    if (hit) buckets[hit.kind].push(`${tag.name} ${shown(hit.url)}`);
  }
  const findings: ScanFinding[] = [];
  const build = (kind: Kind, title: string, description: string, remediation: string): void => {
    const list = buckets[kind];
    if (list.length === 0) return;
    const unique = [...new Set(list)];
    findings.push({
      id: randomUUID(),
      severity: MIXED_CONTENT_RULES[kind].severity,
      category: 'misconfig',
      ruleId: MIXED_CONTENT_RULES[kind].ruleId,
      title,
      description,
      evidence: `${list.length} on ${pageUrl}: ${unique.slice(0, MAX_URLS_SHOWN).join('; ')}${
        unique.length > MAX_URLS_SHOWN ? `; +${unique.length - MAX_URLS_SHOWN} more` : ''
      }`,
      location: pageUrl,
      remediation,
    });
  };
  build(
    'active',
    'Mixed content: insecure scripts, styles or frames on an HTTPS page',
    'The HTTPS page loads code or frames over plain http://. Browsers block most of it, which breaks the page, and any that loads can be rewritten by someone on the network.',
    'Load every script, stylesheet and iframe over https:// (or a protocol-relative or root-relative path). Add `Content-Security-Policy: upgrade-insecure-requests` as a safety net.',
  );
  build(
    'form',
    'Form posts to an insecure http:// address',
    'A form on the HTTPS page submits to a plain http:// URL, so whatever the visitor types is sent unencrypted.',
    'Point the form action at an https:// URL (or a relative path).',
  );
  build(
    'passive',
    'Mixed content: insecure images or media on an HTTPS page',
    'The HTTPS page loads images, audio or video over plain http://. Browsers may show a warning or upgrade them, and an attacker on the network can swap them.',
    'Serve images and media over https://, or use relative paths. `upgrade-insecure-requests` in the CSP upgrades most of them automatically.',
  );
  return findings;
}
