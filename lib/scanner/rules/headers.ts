import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';

/** Severities of the CORS findings and the plain-http finding, read by the methodology page. */
export const CORS_SEVERITY = { wildcard: 'low', wildcardWithCredentials: 'high' } as const;
export const NOT_HTTPS_SEVERITY = 'high' as const;

export const SECURITY_HEADERS: Array<{
  name: string;
  severity: ScanFinding['severity'];
  remediation: string;
}> = [
  {
    name: 'content-security-policy',
    severity: 'medium',
    remediation: 'Add a Content-Security-Policy suitable for your app to reduce XSS impact.',
  },
  {
    name: 'strict-transport-security',
    severity: 'medium',
    remediation:
      'Send Strict-Transport-Security on HTTPS responses (start with a short max-age, then increase).',
  },
  {
    name: 'x-frame-options',
    severity: 'low',
    remediation: 'Set X-Frame-Options or frame-ancestors in CSP to reduce clickjacking risk.',
  },
  {
    name: 'x-content-type-options',
    severity: 'low',
    remediation: 'Set X-Content-Type-Options: nosniff.',
  },
  {
    name: 'referrer-policy',
    severity: 'low',
    remediation: 'Set Referrer-Policy (e.g. strict-origin-when-cross-origin).',
  },
];

export function analyzeSecurityHeaders(
  headers: Headers,
  pageUrl: string,
  isHttps: boolean,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const lower = new Map<string, string>();
  headers.forEach((v, k) => lower.set(k.toLowerCase(), v));

  if (!isHttps) {
    findings.push({
      id: randomUUID(),
      severity: NOT_HTTPS_SEVERITY,
      category: 'tls',
      title: 'Site not served over HTTPS',
      description: 'The scan target uses plain HTTP.',
      evidence: `URL scheme: ${new URL(pageUrl).protocol}`,
      location: pageUrl,
      remediation: 'Enforce HTTPS with redirects and valid TLS certificates.',
    });
  }

  for (const h of SECURITY_HEADERS) {
    if (!lower.has(h.name)) {
      findings.push({
        id: randomUUID(),
        severity: h.severity,
        category: 'headers',
        title: `Missing ${h.name} header`,
        description: `Response did not include ${h.name}.`,
        evidence: `Checked main document response for ${pageUrl}`,
        location: pageUrl,
        remediation: h.remediation,
      });
    }
  }

  const acao = lower.get('access-control-allow-origin');
  if (acao === '*') {
    const acac = lower.get('access-control-allow-credentials');
    if (acac?.toLowerCase() === 'true') {
      findings.push({
        id: randomUUID(),
        severity: CORS_SEVERITY.wildcardWithCredentials,
        category: 'cors',
        title: 'CORS wildcard with credentials',
        description: 'Access-Control-Allow-Origin: * cannot be used with credentials.',
        evidence: 'access-control-allow-origin: * and access-control-allow-credentials: true',
        location: pageUrl,
        remediation: 'Use an explicit origin allowlist when credentials are enabled.',
      });
    } else {
      findings.push({
        id: randomUUID(),
        severity: CORS_SEVERITY.wildcard,
        category: 'cors',
        title: 'Permissive CORS (Access-Control-Allow-Origin: *)',
        description: 'Any origin can read this response in a browser context.',
        evidence: 'access-control-allow-origin: *',
        location: pageUrl,
        remediation:
          'Restrict CORS to trusted origins unless the API is intentionally fully public.',
      });
    }
  }

  return findings;
}
