/**
 * A small, dependency-free "registrable domain" (the part of a hostname a site owner actually
 * registers and controls DNS for), built on a vendored, trimmed snapshot of the Public Suffix List
 * (publicSuffixData.ts: ICANN and private sections, rules of at most three labels). `psl` and
 * `tldts` are not direct dependencies. On top of the list:
 *   - hosting platforms the list does not carry (or carries only per region) are added in
 *     EXTRA_SHARED_HOSTING_SUFFIXES, because the owner of `my-app.vercel.app` or `x.hf.space`
 *     cannot publish DNS records for it and shares the suffix with strangers;
 *   - `amazonaws.com` is "opaque": every hostname there (buckets, API gateways, load balancers,
 *     regional S3 endpoints) belongs to some tenant, so each full hostname is its own site.
 * A host under a private-section or extra suffix is `sharedHosting`: the DNS checks skip it, and
 * two different tenants (`foo.myshopify.com`, `bar.myshopify.com`) are never the same site.
 * Anything the list does not know is treated as `<label>.<last label>`. A wrong guess costs a
 * missing or an extra note, never a request to the target.
 */
import { ICANN_SUFFIX_RULES, PRIVATE_SUFFIX_RULES } from './publicSuffixData';

/**
 * Shared-hosting and app-platform suffixes: every customer gets a subdomain and cannot set DNS
 * records for the suffix. The registrable domain under these is `<label>.<suffix>`. Most are also
 * in the list's private section; these are the ones that are missing there or added on purpose.
 */
const EXTRA_SHARED_HOSTING_SUFFIXES: readonly string[] = [
  'on.aws',
  'b-cdn.net',
  'wordpress.com',
  'bolt.new',
  'hf.space',
  'streamlit.app',
  'myshopify.com',
  'notion.site',
  'azureedge.net',
  'blogspot.com',
  'stackblitz.io',
  'railway.app',
  'glitch.me',
  'amplifyapp.com',
  'amplify.app',
  'vercel.app',
  'now.sh',
  'netlify.app',
  'github.io',
  'gitlab.io',
  'pages.dev',
  'workers.dev',
  'herokuapp.com',
  'onrender.com',
  'fly.dev',
  'web.app',
  'firebaseapp.com',
  'azurewebsites.net',
  'azurestaticapps.net',
  'cloudfront.net',
  'lovable.app',
  'lovableproject.com',
  'bolt.host',
  'replit.app',
  'replit.dev',
  'repl.co',
  'railway.app',
  'run.app',
  'appspot.com',
  'supabase.co',
  'ngrok.io',
  'ngrok-free.app',
  'surge.sh',
  'glitch.me',
  'stackblitz.io',
  'webflow.io',
  'wixsite.com',
  'framer.app',
  'framer.website',
  'carrd.co',
  'bubbleapps.io',
  'v0.app',
  'vusercontent.net',
  'trycloudflare.com',
  'deno.dev',
  'val.run',
  'codesandbox.io',
  'csb.app',
];

/** Suffixes under which every full hostname is a separate tenant (no useful shared parent). */
const OPAQUE_SUFFIXES: readonly string[] = ['amazonaws.com', 'amazonaws.com.cn'];

interface RuleSet {
  normal: Set<string>;
  wildcard: Set<string>;
  exception: Set<string>;
}

function parseRules(text: string, into: RuleSet): void {
  for (const line of text.split('\n')) {
    const r = line.trim();
    if (!r) continue;
    if (r.startsWith('!')) into.exception.add(r.slice(1));
    else if (r.startsWith('*.')) into.wildcard.add(r.slice(2));
    else into.normal.add(r);
  }
}

const ICANN: RuleSet = { normal: new Set(), wildcard: new Set(), exception: new Set() };
const PRIVATE: RuleSet = { normal: new Set(), wildcard: new Set(), exception: new Set() };
parseRules(ICANN_SUFFIX_RULES, ICANN);
parseRules(PRIVATE_SUFFIX_RULES, PRIVATE);
for (const s of EXTRA_SHARED_HOSTING_SUFFIXES) PRIVATE.normal.add(s);

/** Number of trailing labels of `labels` that form the public suffix under `rules` (0 = no match). */
function suffixLength(labels: readonly string[], rules: RuleSet): number {
  let best = 0;
  for (let k = 1; k <= Math.min(labels.length, 4); k++) {
    const candidate = labels.slice(-k).join('.');
    if (rules.exception.has(candidate)) return k - 1;
    if (
      rules.normal.has(candidate) ||
      (k >= 2 && rules.wildcard.has(labels.slice(-(k - 1)).join('.')))
    ) {
      best = k;
    }
  }
  return best;
}

const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export interface DomainInfo {
  /** Lower-cased hostname without a trailing dot. */
  host: string;
  /** Best guess at the domain the owner registers; null for IP literals and single-label names. */
  registrable: string | null;
  /** True when the host is a customer subdomain of a shared-hosting suffix. */
  sharedHosting: boolean;
}

/** Classify a hostname. Pure and linear in the hostname length (callers pass a validated URL host). */
export function domainInfo(hostname: string): DomainInfo {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '').slice(0, 253);
  if (!host || host.includes(':') || host.startsWith('[') || IPV4_RE.test(host)) {
    return { host, registrable: null, sharedHosting: false };
  }
  const labels = host.split('.');
  if (labels.length < 2) return { host, registrable: null, sharedHosting: false };

  for (const suffix of OPAQUE_SUFFIXES) {
    if (host === suffix) return { host, registrable: null, sharedHosting: true };
    if (host.endsWith(`.${suffix}`)) return { host, registrable: host, sharedHosting: true };
  }

  // The longest rule wins across both sections; a private rule marks shared hosting.
  const priv = suffixLength(labels, PRIVATE);
  const icann = suffixLength(labels, ICANN);
  const shared = priv > 0 && priv >= icann;
  const n = Math.max(priv, icann, 1); // the implicit "*" rule: the last label
  if (labels.length <= n) return { host, registrable: null, sharedHosting: shared };
  return { host, registrable: labels.slice(-(n + 1)).join('.'), sharedHosting: shared };
}

/** Registrable domain of a hostname, or null (IP literal, single label, bare public suffix). */
export function registrableDomain(hostname: string): string | null {
  return domainInfo(hostname).registrable;
}
