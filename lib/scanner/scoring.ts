import type { ScanFinding } from './types';

/** Rule ids of certificate trust failures. Each one caps the score (TRUST_SCORE_CAPS). */
export const TLS_TRUST_RULES = {
  expired: 'tls.cert_expired',
  untrusted: 'tls.cert_untrusted',
  notYetValid: 'tls.cert_not_yet_valid',
  hostnameMismatch: 'tls.cert_hostname_mismatch',
  rejected: 'tls.cert_rejected',
} as const;

/**
 * Highest score a report can have while it contains a certificate trust failure. Browsers show a
 * full-page warning for every one of these, so such a site must land clearly below a healthy
 * HTTPS site that is only missing security headers (example.com scores 69). When several apply,
 * the lowest cap wins.
 */
export const TRUST_SCORE_CAPS: Readonly<Record<string, number>> = {
  [TLS_TRUST_RULES.expired]: 35,
  [TLS_TRUST_RULES.untrusted]: 40,
  [TLS_TRUST_RULES.notYetValid]: 40,
  [TLS_TRUST_RULES.hostnameMismatch]: 45,
  [TLS_TRUST_RULES.rejected]: 45,
};

export const SEVERITY_PENALTY: Readonly<Record<ScanFinding['severity'], number>> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 1,
};

/**
 * Notes that say "this is fine" (or are advice only) and cost nothing: an http:// address that
 * upgrades to https (the https site is what was scored), a public client identifier that is not a
 * secret, a published security.txt, the SPF note for a domain with no MX, and a missing CAA record
 * (optional hardening).
 */
export const NO_PENALTY_RULES: ReadonlySet<string> = new Set([
  'tls.http_redirects_to_https',
  'secret.public_client_identifier',
  // Neutral notes: a published security.txt, and advice for a domain that receives no mail.
  'info.security_txt_present',
  'dns.spf_no_mail',
  // Optional hardening, not a weakness.
  'dns.caa_missing',
]);

/** 100 minus a fixed penalty per finding, then capped by any certificate trust failure; 0-100. */
export function scoreFromFindings(findings: ScanFinding[]): number {
  let score = 100;
  for (const f of findings) {
    if (f.ruleId !== undefined && NO_PENALTY_RULES.has(f.ruleId)) continue;
    score -= SEVERITY_PENALTY[f.severity] ?? 1;
  }
  for (const f of findings) {
    const cap = f.ruleId === undefined ? undefined : TRUST_SCORE_CAPS[f.ruleId];
    if (cap !== undefined) score = Math.min(score, cap);
  }
  return Math.max(0, Math.min(100, score));
}

export function countBySeverity(findings: ScanFinding[]) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    c[f.severity] += 1;
  }
  return c;
}
