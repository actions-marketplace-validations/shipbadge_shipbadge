/**
 * A small, dependency-free guess at the "registrable domain" (the part of a hostname a site owner
 * actually registers and controls DNS for). It is NOT the full Public Suffix List: `psl` and
 * `tldts` are not direct dependencies and the list is large. Instead:
 *   - a short table of common multi-label public suffixes (co.uk, com.au, ...) is handled, and
 *   - a short table of shared-hosting suffixes (vercel.app, amplifyapp.com, github.io, ...) is
 *     recognised, because the owner of `my-app.vercel.app` cannot publish DNS records for it.
 * Anything else is treated as `<label>.<last label>`. The email/DNS checks skip shared-hosting
 * hostnames and only ever query the registrable domain, so a wrong guess costs a missing or an
 * extra note, never a request to the target.
 */

/** Public suffixes with two labels that sites commonly register under. */
const MULTI_LABEL_SUFFIXES: ReadonlySet<string> = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'me.uk',
  'ltd.uk',
  'plc.uk',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.nz',
  'org.nz',
  'net.nz',
  'co.jp',
  'ne.jp',
  'or.jp',
  'ac.jp',
  'co.kr',
  'or.kr',
  'co.in',
  'net.in',
  'org.in',
  'co.za',
  'org.za',
  'com.br',
  'net.br',
  'org.br',
  'com.mx',
  'com.ar',
  'com.co',
  'com.pe',
  'com.cn',
  'net.cn',
  'org.cn',
  'com.hk',
  'com.tw',
  'com.sg',
  'com.my',
  'com.ph',
  'com.vn',
  'com.tr',
  'com.ua',
  'com.pl',
  'co.il',
  'co.id',
  'co.th',
  'com.eg',
  'com.sa',
  'com.ng',
  'co.ke',
]);

/**
 * Shared-hosting and app-platform suffixes: every customer gets a subdomain and cannot set DNS
 * records for the suffix. The registrable domain under these is `<label>.<suffix>`.
 */
const SHARED_HOSTING_SUFFIXES: readonly string[] = [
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

  for (const suffix of SHARED_HOSTING_SUFFIXES) {
    if (host === suffix) return { host, registrable: null, sharedHosting: true };
    if (host.endsWith(`.${suffix}`)) {
      const rest = host.slice(0, -(suffix.length + 1)).split('.');
      return { host, registrable: `${rest[rest.length - 1]}.${suffix}`, sharedHosting: true };
    }
  }

  const lastTwo = labels.slice(-2).join('.');
  if (MULTI_LABEL_SUFFIXES.has(lastTwo)) {
    return {
      host,
      registrable: labels.length >= 3 ? labels.slice(-3).join('.') : null,
      sharedHosting: false,
    };
  }
  return { host, registrable: lastTwo, sharedHosting: false };
}

/** Registrable domain of a hostname, or null (IP literal, single label, bare public suffix). */
export function registrableDomain(hostname: string): string | null {
  return domainInfo(hostname).registrable;
}
