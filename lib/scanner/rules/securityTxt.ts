import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';

export const SECURITY_TXT_PATH = '/.well-known/security.txt';
export const SECURITY_TXT_RULE = { ruleId: 'info.security_txt_present', severity: 'info' } as const;

/**
 * Deep scans only: report that `/.well-known/security.txt` exists (RFC 9116) when the response
 * looks like one (HTTP 200, not an HTML page, has a Contact field). Absence is not reported.
 * Costs nothing in the score (see NO_PENALTY_RULES).
 */
export function evaluateSecurityTxt(
  status: number,
  body: string,
  url: string,
  contentType: string | null,
): ScanFinding | null {
  if (status !== 200) return null;
  if (contentType && /html/i.test(contentType)) return null;
  const head = body.slice(0, 16_000);
  if (!/^\s*Contact:\s*\S/im.test(head)) return null;
  const hasExpires = /^\s*Expires:\s*\S/im.test(head);
  return {
    id: randomUUID(),
    severity: SECURITY_TXT_RULE.severity,
    category: 'misconfig',
    ruleId: SECURITY_TXT_RULE.ruleId,
    title: 'security.txt is published',
    description:
      'The site publishes /.well-known/security.txt, so researchers know where to report vulnerabilities.',
    evidence: `HTTP 200 at ${url}; has Contact field${hasExpires ? ' and Expires field' : ', no Expires field (RFC 9116 requires one)'}`,
    location: url,
    remediation: hasExpires
      ? 'Nothing to fix. Keep the Expires date in the future.'
      : 'Add an Expires field (RFC 9116 requires it) and keep it in the future.',
  };
}
