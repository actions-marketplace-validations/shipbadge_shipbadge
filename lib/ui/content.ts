import type { PillKind } from '@/components/reportParts';
import type { Severity } from '@/lib/ui/types';
import { scansADay } from '@/lib/limits';

/**
 * Static landing-page copy and the labelled sample result. Nothing here is a
 * measured statistic: the sample result describes a made-up app.
 */

export interface SampleFinding {
  kind: PillKind;
  title: string;
  /** Plain text; `backticks` render as inline code. */
  body: string;
  fix: string;
}

const SAMPLE_FINDINGS: SampleFinding[] = [
  {
    kind: 'critical',
    title: 'Payment API key exposed in JavaScript',
    body: 'A live-looking secret key sits in `/assets/main-4f2a.js` where anyone can copy it.',
    fix: 'Rotate the key, move the call to a server function.',
  },
  {
    kind: 'high',
    title: 'Environment file reachable',
    body: '`/.env` answers HTTP 200 and returns database credentials.',
    fix: 'Block .env at your host or CDN, then rotate the leaked values.',
  },
  {
    kind: 'medium',
    title: 'Health page leaks internals',
    body: '`/health` shows environment names and service status to the public.',
    fix: 'Return only “ok” publicly; protect the details.',
  },
  {
    kind: 'quantum',
    title: 'No post-quantum key exchange',
    body: 'Server did not offer `X25519MLKEM768`. Traffic recorded today could be decrypted later.',
    fix: 'Enable hybrid PQ TLS at your CDN or host.',
  },
  {
    kind: 'medium',
    title: 'Certificate expires in 12 days, no auto-renew signal',
    body: 'Lifetime is 90 days. The maximum drops to 47 days in 2029, so manual renewal will not scale.',
    fix: 'Switch to automatic renewal (ACME).',
  },
  {
    kind: 'medium',
    title: 'Missing security headers',
    body: 'No `Content-Security-Policy` or `Strict-Transport-Security`.',
    fix: 'Add both headers at the host level.',
  },
  {
    kind: 'low',
    title: 'Server version shown in headers',
    body: 'The `Server` header reveals the software and version.',
    fix: 'Hide or generalize the header.',
  },
];

/** The landing page's "Sample result": a made-up app, always labelled as sample data. */
export const SAMPLE_RESULT = {
  url: 'https://example-app.dev',
  score: 41,
  findings: SAMPLE_FINDINGS,
};

/** Severity counts derived from the sample findings (the quantum bucket is shown separately). */
export function sampleSeverityCounts(): Partial<Record<Severity, number>> {
  const counts: Partial<Record<Severity, number>> = {};
  for (const f of SAMPLE_RESULT.findings) {
    if (f.kind === 'quantum') continue;
    counts[f.kind] = (counts[f.kind] ?? 0) + 1;
  }
  return counts;
}

/** What the scanner looks at (mirrors the finding categories the API returns). */
export const AI_READY_CHECKS = [
  'AI crawler policy (robots.txt)',
  'llms.txt',
  'Content visible without JavaScript',
  'sitemap.xml',
  'Structured data and description',
  'API schema exposure',
  'Agent discovery endpoints',
] as const;

export const SCAN_CHECKS = [
  'Fetching pages and scripts',
  'Looking for exposed secrets',
  'Probing for .env and config files',
  'Reading security headers and CORS',
  'Checking health and debug pages',
  'TLS: post-quantum key exchange',
  'Certificate expiry and lifetime',
];

export const STEP_CHIPS = [
  'secrets in JS',
  '.env files',
  'headers',
  'CORS',
  'health pages',
  'PQ TLS',
  'cert lifetime',
];

/** Homepage meta description. */
export const LANDING_META_DESCRIPTION =
  'A free security score and AI-ready score for AI-built apps. Paste a URL to find exposed secrets, open .env files, weak headers and health-page leaks, with a fix for each finding. Free quick scans, no signup.';

/** Scan page meta description. */
export const SCAN_META_DESCRIPTION =
  'Passive exposure scan for AI-built apps. Find leaked keys, open .env files, verbose health endpoints, weak headers and missing post-quantum TLS before you ship.';

export interface FaqEntry {
  question: string;
  answer: string;
}

/** Official sources used in the quantum band and FAQ. Official pages we verified before adding this copy. */
export const SOURCE_LINKS = {
  nsaAdvisory: {
    label: 'NSA advisory (Dec 2, 2026)',
    href: 'https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/',
  },
  chromeP256: {
    label: 'Chrome Security Team (Dec 3, 2026)',
    href: 'https://blog.google/security/keeping-https-connections-safe-in-chrome/',
  },
  mozillaPqc: {
    label: 'Mozilla (Dec 3, 2026)',
    href: 'https://blog.mozilla.org/en/mozilla/post-quantum-transition/',
  },
  grokBuildPqc: {
    label: "Grok Build's Post-Quantum Upgrade Project",
    href: 'https://grok.com/news/post-quantum-migration-with-grok-build',
  },
} as const;

/** Quantum-band line on P-256. Chrome's announced cutoff is for CA keys, not every P-256 use. */
export const P256_BAND_COPY =
  "Still on P-256? NSA's December 2026 guidance points to P-384 and hybrid post-quantum key exchange. Chrome plans to stop trusting P-256 CA keys on March 15, 2027. Shipbadge checks your live certificate and TLS in seconds.";

/**
 * Complementary positioning. Names Grok Build only because its own Dec 4, 2026 post
 * confirms the repo audit; this is not a partnership or endorsement.
 */
export const COMPLEMENTARY_BAND_COPY =
  "A code audit, such as Grok Build's Post-Quantum Upgrade Project, can fix what's in your repo. Shipbadge verifies what's actually deployed: no repo access needed.";

export const P256_FAQ = {
  question: 'Still on a P-256 certificate?',
  answer:
    "NSA's December 2026 guidance for national security systems points to P-384 or P-521 and hybrid post-quantum key exchange such as X25519MLKEM768. Chrome has announced it intends to stop trusting P-256 CA keys on March 15, 2027, and recommends migrating server keys off P-256. Mozilla is accelerating its post-quantum work and will prefer P-384 over P-256 where hybrid key exchange isn't available. Shipbadge checks the certificate and TLS on your live site in seconds.",
  sources: ['nsaAdvisory', 'chromeP256', 'mozillaPqc'] as const,
};

export const CODE_AUDIT_FAQ = {
  question: 'How is this different from a code audit?',
  answer: COMPLEMENTARY_BAND_COPY,
  sources: ['grokBuildPqc'] as const,
};

/** FAQ entries. The landing page and its FAQPage JSON-LD both render exactly this list. */
export const FAQ_ITEMS: FaqEntry[] = [
  {
    question: 'Is scanning safe for my site?',
    answer:
      "Yes. Scans are read-only and send only GET requests. ShipbadgeBot reads robots.txt first and stops if your site disallows it; if robots.txt can't be fetched within a few seconds, the scan proceeds. The free quick scan also checks for commonly exposed files such as /.env, /.git/HEAD and /health. Those checks do not follow per-path robots rules, because that is what a security scan is for; to opt out entirely, use a User-agent: ShipbadgeBot group with Disallow: /. No exploits, no form submissions, no logins with user credentials.",
  },
  {
    question: 'Which sites can I scan?',
    answer:
      'Only scan sites you own or are authorized to test. See the Acceptable Use page at shipbadge.com/acceptable-use.',
  },
  {
    question: 'Do you need my code or an account?',
    answer:
      'No. Only a public URL. Free scans need no signup, and agents can call the free endpoint.',
  },
  {
    question: 'What does it cost?',
    answer: `Nothing. Shipbadge is free: no signup, no account and no payment details. Each visitor gets ${scansADay()} by default, and a recent scan of the same site is shown again without using one.`,
  },
  {
    question: 'What does “quantum-safe” mean here?',
    answer:
      "We check whether your server negotiates hybrid post-quantum key exchange (such as X25519MLKEM768) during the TLS handshake, which protects today's traffic from future decryption.",
  },
  {
    question: P256_FAQ.question,
    answer: P256_FAQ.answer,
  },
  {
    question: 'What is the AI-ready score?',
    answer:
      'A separate 0 to 100 score for what AI agents and crawlers can see on your site. It runs seven passive checks: your robots.txt policy for AI bots (GPTBot, ClaudeBot and others), llms.txt, whether your home page has text without JavaScript, sitemap.xml, structured data, a public API schema, and agent discovery files. Blocking AI bots is a valid choice and never counts against you. It never changes your security score. A home page with both scores at 80 or above and no critical or high finding can show a free agent-ready badge, valid for 30 days.',
  },
  {
    question: 'How is this different from other scanners?',
    answer:
      'It is built for coding agents to call before a deploy, with a free scan endpoint and structured JSON output, and it also checks post-quantum TLS and certificate lifetimes.',
  },
  {
    question: CODE_AUDIT_FAQ.question,
    answer: CODE_AUDIT_FAQ.answer,
  },
];
