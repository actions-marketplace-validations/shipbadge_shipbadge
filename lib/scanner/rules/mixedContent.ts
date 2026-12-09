import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { documentBase, extractTags, PAGE_TAG_NAMES, type HtmlTag } from './htmlTags';

export const MIXED_CONTENT_RULES = {
  active: { ruleId: 'mixed.active', severity: 'medium' },
  form: { ruleId: 'mixed.form_action', severity: 'medium' },
  passive: { ruleId: 'mixed.passive', severity: 'low' },
} as const;

const MIXED_TAGS: ReadonlySet<string> = new Set([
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
const UPGRADE_RE = /(?:^|[;,\s])upgrade-insecure-requests(?=$|[;,\s])/i;

/** An address without query or fragment (they may carry tokens), capped for evidence. */
function shown(raw: string): string {
  const clean = raw.trim().split(/[?#]/, 1)[0];
  return clean.length > 120 ? `${clean.slice(0, 117)}...` : clean;
}

type Kind = 'active' | 'form' | 'passive';

/** Whether the value resolves, against the document base, to a plain http:// address. */
function insecure(raw: string | undefined, base: URL): raw is string {
  if (raw === undefined) return false;
  try {
    return new URL(raw.trim(), base).protocol === 'http:';
  } catch {
    return false;
  }
}

function classify(tag: HtmlTag, base: URL): { kind: Kind; url: string } | null {
  const a = tag.attrs;
  const INSECURE = (v: string | undefined): v is string => insecure(v, base);
  switch (tag.name) {
    case 'script':
    case 'iframe':
    case 'embed':
      return INSECURE(a.src) ? { kind: 'active', url: a.src } : null;
    case 'object':
      return INSECURE(a.data) ? { kind: 'active', url: a.data } : null;
    case 'link': {
      // Only resources the browser loads and applies; canonical, alternate and similar are just hints.
      const rel = (a.rel ?? '').toLowerCase();
      const loads = /(?:^|\s)(?:stylesheet|preload|modulepreload|prefetch)(?:\s|$)/.test(rel);
      return loads && INSECURE(a.href) ? { kind: 'active', url: a.href } : null;
    }
    case 'form':
      return INSECURE(a.action) ? { kind: 'form', url: a.action } : null;
    case 'img':
    case 'audio':
    case 'video':
    case 'source':
      return INSECURE(a.src) ? { kind: 'passive', url: a.src } : null;
    default:
      return null;
  }
}

/** True when a Content-Security-Policy header or meta tag carries `upgrade-insecure-requests`. */
function upgradesInsecureRequests(tags: readonly HtmlTag[], headers: Headers | undefined): boolean {
  // Report-Only policies are not enforced, so their directives upgrade nothing.
  if (UPGRADE_RE.test(headers?.get('content-security-policy') ?? '')) return true;
  return tags.some(
    (t) =>
      t.name === 'meta' &&
      (t.attrs['http-equiv'] ?? '').trim().toLowerCase() === 'content-security-policy' &&
      UPGRADE_RE.test(t.attrs.content ?? ''),
  );
}

/**
 * Mixed content on an https page, read from the HTML already fetched (no request). http:// scripts,
 * stylesheets, iframes and embeds are active mixed content (medium: a network attacker can rewrite
 * the page); a form that posts to http:// sends what the visitor types in the clear (medium);
 * http:// images and media are passive (low). One finding per class. Relative URLs resolve against
 * `<base href>`. When the page's CSP (header or meta) has `upgrade-insecure-requests`, browsers
 * rewrite subresource requests to https, so the script, frame, image and media findings are
 * skipped; form actions stay (those are navigations, not upgraded in every case) but drop to low
 * with a note. `srcset`, CSS `url()` and resources added by JavaScript are not inspected.
 * `html` may be the raw page or the tag list the engine already extracted.
 */
export function analyzeMixedContent(
  html: string | readonly HtmlTag[],
  pageUrl: string,
  isHttps: boolean,
  headers?: Headers,
): ScanFinding[] {
  if (!isHttps) return []; // a plain-http page is already reported as not served over HTTPS
  const tags = typeof html === 'string' ? extractTags(html, PAGE_TAG_NAMES) : html;
  let base: URL;
  try {
    base = documentBase(tags, pageUrl);
  } catch {
    return [];
  }
  const upgraded = upgradesInsecureRequests(tags, headers);
  const buckets: Record<Kind, string[]> = { active: [], form: [], passive: [] };
  for (const tag of tags) {
    if (!MIXED_TAGS.has(tag.name)) continue;
    const hit = classify(tag, base);
    if (!hit || (upgraded && hit.kind !== 'form')) continue;
    const absolute = /^\s*http:\/\//i.test(hit.url) ? hit.url : new URL(hit.url.trim(), base).href;
    buckets[hit.kind].push(`${tag.name} ${shown(absolute)}`);
  }
  const findings: ScanFinding[] = [];
  const build = (kind: Kind, title: string, description: string, remediation: string): void => {
    const list = buckets[kind];
    if (list.length === 0) return;
    const unique = [...new Set(list)];
    findings.push({
      id: randomUUID(),
      severity: kind === 'form' && upgraded ? 'low' : MIXED_CONTENT_RULES[kind].severity,
      category: 'misconfig',
      ruleId: MIXED_CONTENT_RULES[kind].ruleId,
      title,
      description:
        kind === 'form' && upgraded
          ? `${description} The page sets upgrade-insecure-requests, which upgrades many requests but not every form submission (a cross-site form post is not upgraded), so this is reported at low severity.`
          : description,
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
