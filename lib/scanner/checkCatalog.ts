import type { Severity } from './types';
import { SECURITY_HEADERS, CORS_SEVERITY, NOT_HTTPS_SEVERITY } from './rules/headers';
import { SECRET_NOTE_RULES, SECRET_RULES } from './rules/secrets';
import { PUBLIC_ENV_RULE } from './rules/publicEnv';
import { BACKEND_SEVERITY } from './rules/backends';
import { QUICK_PATH_PROBES, SENSITIVE_PATH_PROBES } from './rules/paths';
import { COOKIE_RULES } from './rules/cookies';
import { MIXED_CONTENT_RULES } from './rules/mixedContent';
import { SRI_RULE, SRI_EXEMPT_HOSTS } from './rules/sri';
import { DNS_RULES } from './rules/dnsHygiene';
import { SOURCE_MAP_SEVERITY } from './sourceMaps';
import { SECURITY_TXT_RULE, SECURITY_TXT_PATH } from './rules/securityTxt';

/**
 * Every security check, described for the /methodology page. Severities of the checks that have a
 * table or constant in code (headers, exposed files, the cookie/mixed-content/SRI/DNS rules) are
 * read from that code, so the page cannot drift from what the scanner reports. The rest are
 * written here and are checked against the rule modules by tests/methodology.test.tsx.
 */

export interface CatalogCheck {
  id: string;
  name: string;
  looksFor: string;
  /** One severity, or several (a check can be graded by how bad the finding is). */
  severity: Severity | string;
  why: string;
  /** Where the check reads from: 'page' (already fetched, 0 extra requests), 'dns', 'probe' or 'tls'. */
  source: 'page' | 'dns' | 'probe' | 'tls' | 'script';
  /** Deep scans only. */
  deepOnly?: boolean;
}

export interface CatalogGroup {
  id: string;
  title: string;
  intro: string;
  checks: CatalogCheck[];
}

const SEVERITY_ORDER: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** The distinct severities of the provider-key patterns, for example "critical or high". */
const SECRET_PATTERN_SEVERITIES = SEVERITY_ORDER.filter((s) =>
  SECRET_RULES.some((r) => r.severity === s),
).join(' or ');

const headerWhy: Record<string, string> = {
  'content-security-policy':
    'A CSP limits where scripts can load from, which contains the damage of a cross-site scripting bug.',
  'strict-transport-security':
    'HSTS tells browsers to always use HTTPS, which stops downgrade and first-request interception.',
  'x-frame-options': 'Stops other sites from framing the page for clickjacking.',
  'x-content-type-options': 'nosniff stops browsers from guessing a script type for a file.',
  'referrer-policy': 'Limits how much of the page address is sent to other sites.',
};

export const CHECK_GROUPS: CatalogGroup[] = [
  {
    id: 'secrets',
    title: 'Secrets and exposed files',
    intro:
      'Things that should never be public. Secret values are redacted in every report; only names and short previews are shown.',
    checks: [
      {
        id: 'secret.patterns',
        name: 'Secrets in pages, scripts and source maps',
        looksFor:
          'Provider key formats (cloud, payment, AI, git hosting, chat), private key blocks and credential-shaped strings in the home page, up to a few linked scripts and any source maps.',
        severity: SECRET_PATTERN_SEVERITIES,
        why: 'Anyone who can load the page can copy the key and use it as you.',
        source: 'script',
      },
      {
        id: PUBLIC_ENV_RULE.ruleId,
        name: 'Secret-named public environment variable with a value',
        looksFor:
          'A variable with a public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, PUBLIC_, EXPO_PUBLIC_, NUXT_PUBLIC_, GATSBY_) and a clearly secret name (SECRET, SERVICE_ROLE, PRIVATE_KEY, PASSWORD, DATABASE_URL, or an OpenAI, Anthropic, OpenRouter, SendGrid or Resend key) that has a real value in the home page’s own data (the __NEXT_DATA__ script and server component payloads). Credential-like values are rated high and plain-word values are rated low. Placeholders, empty and short values, framework references and keys that are public by design are ignored, and so is text that only mentions a name.',
        severity: `${PUBLIC_ENV_RULE.severity} or ${PUBLIC_ENV_RULE.lowSeverity}`,
        why: 'A public prefix sends the value to every visitor. This reads only the page’s data, so it cannot see names the bundler already inlined into scripts; those values are still caught by the key-format patterns above.',
        source: 'page',
      },
      {
        id: SECRET_NOTE_RULES.browserConfigKey.ruleId,
        name: 'Key in browser config that is probably public',
        looksFor: 'A key-like value in client configuration that providers document as public.',
        severity: SECRET_NOTE_RULES.browserConfigKey.severity,
        why: 'Probably fine, but worth confirming it is restricted to your domain.',
        source: 'script',
      },
      {
        id: SECRET_NOTE_RULES.publicIdentifier.ruleId,
        name: 'Public client identifier',
        looksFor:
          'Identifiers meant to be public, such as a Supabase anon key or a Firebase web key.',
        severity: SECRET_NOTE_RULES.publicIdentifier.severity,
        why: 'Reported as a note so you can check that data rules protect what the key can reach. No score cost.',
        source: 'script',
      },
      ...SENSITIVE_PATH_PROBES.map((p) => ({
        id: `path.${p.path}`,
        name: p.title,
        looksFor: `GET ${p.path} answers with real content (single-page-app fallbacks that return the home page are ignored).`,
        severity: p.severity,
        why: p.remediation,
        source: 'probe' as const,
        deepOnly: !QUICK_PATH_PROBES.includes(p.path),
      })),
      {
        id: 'source_map',
        name: 'Source map publicly accessible',
        looksFor: 'A .map file next to a script that returns the original source.',
        severity: SOURCE_MAP_SEVERITY,
        why: 'Source maps can expose original source and embedded secrets.',
        source: 'probe',
        deepOnly: true,
      },
      {
        id: 'backend.supabase',
        name: 'Backend signals (Supabase, Firebase)',
        looksFor:
          'A Supabase URL and anon key, or a Firebase web key, in the page; deep scans also ask the Supabase REST endpoint whether anonymous reads return rows.',
        severity: `${BACKEND_SEVERITY.signal}, ${BACKEND_SEVERITY.rlsResponded} or ${BACKEND_SEVERITY.rlsRows}`,
        why: 'An anon key is fine only when row level security is on; without it the whole table is public.',
        source: 'probe',
      },
    ],
  },
  {
    id: 'headers',
    title: 'Headers, CORS and cookies',
    intro: 'Read from the home page response that was already fetched: no extra request.',
    checks: [
      ...SECURITY_HEADERS.map((h) => ({
        id: `header.${h.name}`,
        name: `Missing ${h.name}`,
        looksFor: `The ${h.name} response header is absent.`,
        severity: h.severity,
        why: headerWhy[h.name] ?? h.remediation,
        source: 'page' as const,
      })),
      {
        id: 'cors.wildcard',
        name: 'Permissive CORS',
        looksFor:
          'Access-Control-Allow-Origin: *, and the wildcard sent together with Access-Control-Allow-Credentials: true.',
        severity: `${CORS_SEVERITY.wildcard} (${CORS_SEVERITY.wildcardWithCredentials} with credentials)`,
        why: 'With * any website can read the response in a browser, so only public data belongs behind it. Browsers refuse to honour * on a credentialed request, so the combination is a broken CORS setup rather than a working leak; it is rated high because the usual workaround, echoing back any Origin, is unsafe. Use an explicit origin allowlist.',
        source: 'page',
      },
      {
        id: COOKIE_RULES.session.ruleId,
        name: 'Session cookies missing flags',
        looksFor:
          'Set-Cookie headers for session-like names (sid, session, sess, auth, jwt, access_token, refresh_token, remember, __Host-/__Secure- prefixed and similar) that lack Secure (on https), HttpOnly or SameSite. Cookies being deleted (Max-Age=0, an Expires in the past, value "deleted") are ignored. Cookie values are never read into the report; names only.',
        severity: COOKIE_RULES.session.severity,
        why: 'Secure keeps the cookie off plain HTTP, HttpOnly hides it from page scripts, SameSite limits cross-site requests.',
        source: 'page',
      },
      {
        id: COOKIE_RULES.other.ruleId,
        name: 'Other cookies missing Secure or SameSite',
        looksFor: 'Any other cookie without Secure (on https) or an explicit SameSite.',
        severity: COOKIE_RULES.other.severity,
        why: 'Weaker exposure than a session cookie, but the same flags are cheap to add. HttpOnly is not required for these because scripts often read them on purpose; CSRF/XSRF token cookies must stay readable, so they only need Secure and SameSite.',
        source: 'page',
      },
    ],
  },
  {
    id: 'content',
    title: 'Page content',
    intro: 'Read from the home page HTML that was already fetched: no extra request.',
    checks: [
      {
        id: MIXED_CONTENT_RULES.active.ruleId,
        name: 'Mixed content: scripts, styles and frames',
        looksFor:
          'On an https page, script, stylesheet, iframe, embed or object loaded from http://. Skipped when the page sets upgrade-insecure-requests in its Content-Security-Policy header or meta tag.',
        severity: MIXED_CONTENT_RULES.active.severity,
        why: 'Active content over HTTP can be rewritten by anyone on the network, and browsers block it.',
        source: 'page',
      },
      {
        id: MIXED_CONTENT_RULES.form.ruleId,
        name: 'Form posts to http://',
        looksFor:
          'A form whose action is a plain http:// address on an https page. Rated low instead of medium when the page sets upgrade-insecure-requests, which does not upgrade every form post.',
        severity: `${MIXED_CONTENT_RULES.form.severity} (low with upgrade-insecure-requests)`,
        why: 'What the visitor types is sent unencrypted.',
        source: 'page',
      },
      {
        id: MIXED_CONTENT_RULES.passive.ruleId,
        name: 'Mixed content: images and media',
        looksFor:
          'On an https page, img, audio or video loaded from http://. Skipped when the page sets upgrade-insecure-requests.',
        severity: MIXED_CONTENT_RULES.passive.severity,
        why: 'Passive content is less dangerous but can be swapped, and it triggers browser warnings.',
        source: 'page',
      },
      {
        id: SRI_RULE.ruleId,
        name: 'Third-party scripts without Subresource Integrity',
        looksFor: `A script src on another site (different registrable domain) with no integrity attribute. Skipped: same-site hosts, the site's own asset domain (the site's name plus an asset word such as assets, static or cdn: githubassets.com for github.com; never on shared hosting names such as myshopify.com) and vendors that must be loaded unpinned (${SRI_EXEMPT_HOSTS.length} well-known hosts such as tag managers and payment widgets).`,
        severity: SRI_RULE.severity,
        why: 'If the third-party host is compromised, its code runs on your page. A hash makes the browser refuse a changed file.',
        source: 'page',
      },
    ],
  },
  {
    id: 'dns',
    title: 'Email and DNS hygiene',
    intro:
      "DNS lookups for the site's registrable domain (TXT, MX and CAA) with a short time limit, in parallel with the other checks. Nothing extra is sent to the site. Sites on shared hosting names (for example *.vercel.app) are skipped, because their owners cannot publish these records. A lookup that fails or times out produces no finding; a record is only called missing when DNS says it does not exist.",
    checks: [
      {
        id: DNS_RULES.dmarcMissing.ruleId,
        name: 'No DMARC record',
        looksFor: 'No v=DMARC1 TXT record at _dmarc.<domain>.',
        severity: DNS_RULES.dmarcMissing.severity,
        why: 'Without DMARC, anyone can send mail that appears to come from your domain.',
        source: 'dns',
      },
      {
        id: DNS_RULES.dmarcNone.ruleId,
        name: 'DMARC policy p=none',
        looksFor: 'A DMARC record whose policy is none (monitor only).',
        severity: DNS_RULES.dmarcNone.severity,
        why: 'Monitoring is a good first step, but forged mail is still delivered.',
        source: 'dns',
      },
      {
        id: DNS_RULES.spfMissing.ruleId,
        name: 'No SPF record (domain receives mail)',
        looksFor: 'MX records exist but no v=spf1 TXT record at the domain.',
        severity: DNS_RULES.spfMissing.severity,
        why: 'Receivers cannot check which servers may send for you.',
        source: 'dns',
      },
      {
        id: DNS_RULES.spfNoMail.ruleId,
        name: 'No SPF record (domain has no MX)',
        looksFor:
          'No MX and no SPF. Not reported as a problem: a domain that sends no mail should publish v=spf1 -all.',
        severity: DNS_RULES.spfNoMail.severity,
        why: 'Advice only; costs no score.',
        source: 'dns',
      },
      {
        id: DNS_RULES.caaMissing.ruleId,
        name: 'No CAA record',
        looksFor: 'No CAA record at the domain.',
        severity: DNS_RULES.caaMissing.severity,
        why: 'CAA limits which certificate authorities may issue for the domain. Optional hardening; costs no score.',
        source: 'dns',
      },
    ],
  },
  {
    id: 'tls',
    title: 'HTTPS and TLS',
    intro:
      'One TLS handshake with the site, plus what the page fetch learned about redirects and certificates.',
    checks: [
      {
        id: 'tls.https',
        name: 'Site not served over HTTPS',
        looksFor: 'The scanned URL is plain http:// and does not end on https.',
        severity: NOT_HTTPS_SEVERITY,
        why: 'Everything, including logins, travels in the clear.',
        source: 'tls',
      },
      {
        id: 'tls.trust',
        name: 'Certificate trust failures',
        looksFor:
          'Expired, untrusted (self-signed or unknown issuer), not yet valid, or wrong hostname.',
        severity: 'critical or high',
        why: 'Browsers show a full-page warning. These also cap the score (see the scoring section).',
        source: 'tls',
      },
      {
        id: 'tls.version',
        name: 'TLS version',
        looksFor:
          'Negotiated protocol below TLS 1.2 (high) or TLS 1.2 where 1.3 is expected (low).',
        severity: 'high or low',
        why: 'Old protocols have known weaknesses; TLS 1.3 is needed for post-quantum key exchange.',
        source: 'tls',
      },
      {
        id: 'tls.pq',
        name: 'Hybrid post-quantum key exchange',
        looksFor: 'Whether the server negotiates X25519MLKEM768.',
        severity: 'low (info when it could not be tested)',
        why: 'Traffic recorded today could be decrypted later by a quantum computer.',
        source: 'tls',
      },
      {
        id: 'tls.certificate',
        name: 'Certificate expiry, lifetime and key',
        looksFor:
          'Days until expiry, lifetime against the CA/B Forum schedule, and key type and size (RSA under 2048 bits is high).',
        severity: 'critical, high, medium, low or info',
        why: 'Expiry causes outages, shrinking lifetimes make manual renewal unworkable, and weak keys can be broken.',
        source: 'tls',
      },
      {
        id: 'tls.chain',
        name: 'Chrome distrust of P-256 CA keys',
        looksFor:
          'A CA in the chain with an ECDSA P-256 key, which Chrome distrusts from March 15, 2027.',
        severity:
          'high (if the certificate outlives the cutoff), low, or info when it could not be checked',
        why: 'Certificates chaining to those CAs stop working in Chrome after the cutoff.',
        source: 'tls',
      },
      {
        id: 'tls.http_redirects_to_https',
        name: 'HTTP redirects to HTTPS',
        looksFor: 'An http:// address that upgrades to https. The https site is what is scored.',
        severity: 'info',
        why: 'A note that this is fine. No score cost.',
        source: 'tls',
      },
    ],
  },
  {
    id: 'deep',
    title: 'Deep scan only',
    intro: 'Deep scans read a longer list of files. Quick scans never request these.',
    checks: [
      {
        id: SECURITY_TXT_RULE.ruleId,
        name: 'security.txt published',
        looksFor: `${SECURITY_TXT_PATH} exists with a Contact field (RFC 9116).`,
        severity: SECURITY_TXT_RULE.severity,
        why: 'Tells researchers where to report a problem. Reported only when present; absence is not a finding. No score cost.',
        source: 'probe',
        deepOnly: true,
      },
    ],
  },
];
