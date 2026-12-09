/**
 * Scoring: 100 minus a fixed penalty per finding (unchanged), then capped when a certificate trust
 * failure is present so a site browsers refuse lands clearly below a healthy site that is only
 * missing headers (example.com: 69).
 */
import { describe, it, expect } from 'vitest';
import type { ScanFinding } from '../lib/scanner/types';
import {
  NO_PENALTY_RULES,
  scoreFromFindings,
  TLS_TRUST_RULES,
  TRUST_SCORE_CAPS,
} from '../lib/scanner/scoring';
import { classifyCertVerifyError, findingForCertFailure } from '../lib/scanner/fetchErrors';
import { certExpiryFinding } from '../lib/scanner/rules/tls';

let n = 0;
const f = (severity: ScanFinding['severity'], ruleId?: string): ScanFinding => ({
  id: String(n++),
  severity,
  category: 'tls',
  title: `finding ${n}`,
  description: '',
  evidence: '',
  remediation: '',
  ...(ruleId ? { ruleId } : {}),
});
const times = (k: number, s: ScanFinding['severity']) => Array.from({ length: k }, () => f(s));

describe('scoreFromFindings: healthy sites keep their scores', () => {
  it.each([
    ['cloudflare.com (2 low)', times(2, 'low'), 94],
    ['mozilla.org / letsencrypt.org (1 low)', times(1, 'low'), 97],
    ['example.com (2 medium, 5 low)', [...times(2, 'medium'), ...times(5, 'low')], 69],
    [
      'http-only site (1 high, 2 medium, 3 low)',
      [...times(1, 'high'), ...times(2, 'medium'), ...times(3, 'low')],
      60,
    ],
  ])('%s -> %i', (_label, findings, score) => {
    expect(scoreFromFindings(findings)).toBe(score);
  });

  it('stays within 0-100', () => {
    expect(scoreFromFindings([])).toBe(100);
    expect(scoreFromFindings(times(10, 'critical'))).toBe(0);
  });

  it('"all good" notes cost nothing: http->https redirect and public client identifiers; other info costs 1', () => {
    const githubHttps = times(3, 'low'); // https://github.com: 91
    expect(scoreFromFindings(githubHttps)).toBe(91);
    expect(scoreFromFindings([...githubHttps, f('info', 'tls.http_redirects_to_https')])).toBe(91);
    expect(
      scoreFromFindings([
        f('info', 'secret.public_client_identifier'),
        f('info', 'secret.public_client_identifier'),
      ]),
    ).toBe(100);
    expect(scoreFromFindings([f('info')])).toBe(99);
  });
});

describe('scoreFromFindings: certificate trust failures cap the score', () => {
  it('caps: expired 35, untrusted / not yet valid 40, hostname mismatch / other rejection 45', () => {
    expect(TRUST_SCORE_CAPS).toEqual({
      'tls.cert_expired': 35,
      'tls.cert_untrusted': 40,
      'tls.cert_not_yet_valid': 40,
      'tls.cert_hostname_mismatch': 45,
      'tls.cert_rejected': 45,
    });
  });

  it.each([
    // QA: expired.badssl.com 66, self-signed / untrusted-root 68, wrong.host 76.
    [
      'expired (critical + 3 low)',
      [f('critical', TLS_TRUST_RULES.expired), ...times(3, 'low')],
      35,
    ],
    [
      'self-signed (high + medium + 3 low)',
      [f('high', TLS_TRUST_RULES.untrusted), f('medium'), ...times(3, 'low')],
      40,
    ],
    [
      'hostname mismatch (high + 3 low)',
      [f('high', TLS_TRUST_RULES.hostnameMismatch), ...times(3, 'low')],
      45,
    ],
  ])('%s -> %i, clearly below example.com (69)', (_label, findings, score) => {
    expect(scoreFromFindings(findings)).toBe(score);
    expect(score).toBeLessThan(69 - 20);
  });

  it('the lowest cap wins and a lower penalty score is never raised', () => {
    expect(
      scoreFromFindings([
        f('high', TLS_TRUST_RULES.hostnameMismatch),
        f('critical', TLS_TRUST_RULES.expired),
      ]),
    ).toBe(35);
    expect(
      scoreFromFindings([f('critical', TLS_TRUST_RULES.expired), ...times(4, 'critical')]),
    ).toBe(0);
  });

  it('findings without a trust rule id never cap', () => {
    expect(scoreFromFindings([f('high'), f('low')])).toBe(82);
  });

  it('every certificate failure finding and the expired-certificate finding carry a capping rule id', () => {
    for (const code of [
      'CERT_HAS_EXPIRED',
      'CERT_NOT_YET_VALID',
      'DEPTH_ZERO_SELF_SIGNED_CERT',
      'SELF_SIGNED_CERT_IN_CHAIN',
      'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
      'ERR_TLS_CERT_ALTNAME_INVALID',
      'CERT_REVOKED',
    ]) {
      const finding = findingForCertFailure(classifyCertVerifyError(code), 'x.test:443', {})!;
      expect(TRUST_SCORE_CAPS[finding.ruleId!], code).toBeDefined();
    }
    const expired = certExpiryFinding(
      {
        subject: 'x',
        issuer: 'X',
        keyType: 'EC',
        notBefore: new Date('2015-04-09'),
        notAfter: new Date('2015-04-12'),
      },
      new Date('2026-12-05'),
      'x.test:443',
    )!;
    expect(expired.ruleId).toBe(TLS_TRUST_RULES.expired);
  });
});

describe('CAA missing costs nothing', () => {
  const caa = {
    id: 'x',
    severity: 'info' as const,
    category: 'misconfig' as const,
    ruleId: 'dns.caa_missing',
    title: 'No CAA record',
    description: '',
    evidence: '',
    location: 'example.com',
    remediation: '',
  };
  it('is a no-penalty rule and leaves the score unchanged', () => {
    expect(NO_PENALTY_RULES.has('dns.caa_missing')).toBe(true);
    expect(scoreFromFindings([caa])).toBe(100);
    const low = { ...caa, severity: 'low' as const, ruleId: 'dns.dmarc_missing' };
    expect(scoreFromFindings([low, caa])).toBe(scoreFromFindings([low]));
  });
});
