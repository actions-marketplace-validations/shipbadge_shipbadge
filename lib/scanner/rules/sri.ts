import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { domainInfo } from '../registrableDomain';
import { extractTags } from './htmlTags';

export const SRI_RULE = { ruleId: 'sri.missing', severity: 'low' } as const;

/**
 * Vendors whose script URL is meant to be loaded as-is: the file changes without notice (tag
 * managers, payment and captcha widgets, analytics), so a pinned hash would break the site, and
 * the vendor says not to add one. Matched on the exact host or a subdomain. Hosts that serve
 * versioned files and support hashes (jsdelivr, unpkg, cdnjs, ...) are deliberately NOT here.
 */
export const SRI_EXEMPT_HOSTS: readonly string[] = [
  'googletagmanager.com',
  'google-analytics.com',
  'googleadservices.com',
  'doubleclick.net',
  'google.com',
  'gstatic.com',
  'connect.facebook.net',
  'js.stripe.com',
  'js.stripe.network',
  'challenges.cloudflare.com',
  'static.cloudflareinsights.com',
  'platform.twitter.com',
  'cdn.segment.com',
  'js.hs-scripts.com',
  'static.hotjar.com',
  'js.intercomcdn.com',
  'widget.intercom.io',
  'plausible.io',
  'js.sentry-cdn.com',
  'browser.sentry-cdn.com',
  'clarity.ms',
];

const MAX_HOSTS_SHOWN = 6;

/**
 * A site's own asset domain usually extends its name: github.com loads from githubassets.com,
 * example.com from example-static.net. Treated as first-party when the other registrable domain's
 * first label is the page's label (at least 4 letters) followed by a separator, digit or a word such
 * as assets, static, cdn or content; "shop" does not match "shopify".
 */
function isOwnAssetDomain(pageSite: string, otherSite: string): boolean {
  const mine = pageSite.split('.')[0];
  const theirs = otherSite.split('.')[0];
  if (mine.length < 4 || !theirs.startsWith(mine)) return false;
  return /^(?:[-_0-9]|(?:assets?|static|cdn|content|usercontent|img|images|media|files|edge)(?:$|[-_0-9]))/.test(
    theirs.slice(mine.length),
  );
}

const matchesHost = (host: string, base: string) => host === base || host.endsWith(`.${base}`);

/**
 * Third-party `<script src>` loaded from another site without an `integrity` attribute. "Another
 * site" means a different registrable domain than the page (subdomains such as cdn.example.com for
 * example.com are treated as first-party, and so is an asset domain that extends the site's name,
 * like githubassets.com for github.com), and well-known vendors that must be loaded unpinned are
 * skipped (SRI_EXEMPT_HOSTS). Reads the HTML already fetched; one low finding listing the hosts.
 */
export function analyzeSri(html: string, pageUrl: string): ScanFinding[] {
  let page: URL;
  try {
    page = new URL(pageUrl);
  } catch {
    return [];
  }
  const pageInfo = domainInfo(page.hostname);
  const pageSite = pageInfo.registrable ?? pageInfo.host;
  const missing = new Map<string, number>();
  for (const tag of extractTags(html, new Set(['script']))) {
    const src = tag.attrs.src;
    if (src === undefined || src.trim() === '') continue;
    if (tag.attrs.integrity !== undefined && tag.attrs.integrity.trim() !== '') continue;
    let u: URL;
    try {
      u = new URL(src.trim(), page);
    } catch {
      continue;
    }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') continue;
    const info = domainInfo(u.hostname);
    const site = info.registrable ?? info.host;
    if (site === pageSite || isOwnAssetDomain(pageSite, site)) continue;
    if (SRI_EXEMPT_HOSTS.some((h) => matchesHost(info.host, h))) continue;
    missing.set(info.host, (missing.get(info.host) ?? 0) + 1);
  }
  if (missing.size === 0) return [];
  const hosts = [...missing.entries()];
  const total = hosts.reduce((n, [, c]) => n + c, 0);
  return [
    {
      id: randomUUID(),
      severity: SRI_RULE.severity,
      category: 'misconfig',
      ruleId: SRI_RULE.ruleId,
      title: 'Third-party scripts without Subresource Integrity',
      description:
        "The page loads scripts from other sites without an integrity hash. If one of those hosts is compromised, the attacker's code runs on your page with full access to it.",
      evidence: `${total} script${total === 1 ? '' : 's'} from ${hosts.length} other host${hosts.length === 1 ? '' : 's'} without integrity: ${hosts
        .slice(0, MAX_HOSTS_SHOWN)
        .map(([h, c]) => (c > 1 ? `${h} (${c})` : h))
        .join(
          ', ',
        )}${hosts.length > MAX_HOSTS_SHOWN ? `, +${hosts.length - MAX_HOSTS_SHOWN} more` : ''}`,
      location: pageUrl,
      remediation:
        'Add `integrity="sha384-..."` and `crossorigin="anonymous"` to each third-party script tag, pinned to a specific version (generate the hash with `openssl dgst -sha384 -binary file.js | openssl base64 -A`), or self-host the file.',
    },
  ];
}
