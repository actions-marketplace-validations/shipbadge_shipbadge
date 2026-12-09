import type { ScanFinding } from './types';
import { randomUUID } from 'node:crypto';
import { TLS_TRUST_RULES } from './scoring';
import { DNS_NOT_FOUND_MESSAGE } from './ssrf';

/**
 * Classification of page-fetch failures, so a site with a broken certificate (or an
 * unreachable one) produces a clean, friendly outcome instead of an HTTP 500.
 */
export type FetchFailureKind =
  | 'cert_expired'
  | 'cert_not_yet_valid'
  | 'cert_self_signed'
  | 'cert_untrusted'
  | 'cert_hostname_mismatch'
  | 'cert_other'
  | 'timeout'
  | 'refused'
  | 'dns'
  | 'reset'
  | 'unknown';

export interface FetchFailure {
  kind: FetchFailureKind;
  /** Low-level error code (e.g. CERT_HAS_EXPIRED), when one was available. */
  code?: string;
  /** Short, user-facing explanation. Never includes stack traces or internal details. */
  message: string;
}

/** Thrown by the engine when no report can be produced; carries a safe HTTP status and code. */
export class ScanFetchError extends Error {
  readonly statusCode: number;
  readonly code: string;
  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = 'ScanFetchError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

function errorCode(error: unknown): string | undefined {
  const e = error as {
    code?: unknown;
    cause?: { code?: unknown; cause?: { code?: unknown } };
  } | null;
  const code = e?.cause?.code ?? e?.cause?.cause?.code ?? e?.code;
  return typeof code === 'string' ? code : undefined;
}

export function classifyFetchError(error: unknown): FetchFailure {
  const code = errorCode(error);
  const name = (error as { name?: string } | null)?.name;
  switch (code) {
    case 'CERT_HAS_EXPIRED':
      return { kind: 'cert_expired', code, message: 'its TLS certificate has expired' };
    case 'CERT_NOT_YET_VALID':
      return { kind: 'cert_not_yet_valid', code, message: 'its TLS certificate is not valid yet' };
    case 'DEPTH_ZERO_SELF_SIGNED_CERT':
    case 'SELF_SIGNED_CERT_IN_CHAIN':
      return {
        kind: 'cert_self_signed',
        code,
        message:
          code === 'SELF_SIGNED_CERT_IN_CHAIN'
            ? 'its TLS certificate chain ends in an untrusted (self-signed) root'
            : 'its TLS certificate is self-signed',
      };
    case 'UNABLE_TO_VERIFY_LEAF_SIGNATURE':
    case 'UNABLE_TO_GET_ISSUER_CERT':
    case 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY':
      return {
        kind: 'cert_untrusted',
        code,
        message: 'its TLS certificate chain could not be verified (missing or untrusted issuer)',
      };
    case 'ERR_TLS_CERT_ALTNAME_INVALID':
      return {
        kind: 'cert_hostname_mismatch',
        code,
        message: 'its TLS certificate was issued for a different hostname',
      };
    case 'ECONNREFUSED':
      return { kind: 'refused', code, message: 'the server refused the connection' };
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      return { kind: 'dns', code, message: 'the hostname could not be resolved' };
    case 'ETIMEDOUT':
    case 'UND_ERR_CONNECT_TIMEOUT':
    case 'UND_ERR_HEADERS_TIMEOUT':
    case 'UND_ERR_BODY_TIMEOUT':
      return { kind: 'timeout', code, message: 'the server took too long to respond' };
    case 'ECONNRESET':
    case 'EPIPE':
    case 'UND_ERR_SOCKET':
      return { kind: 'reset', code, message: 'the connection was closed before the page loaded' };
    default:
      break;
  }
  if (name === 'AbortError' || name === 'TimeoutError') {
    return { kind: 'timeout', code, message: 'the server took too long to respond' };
  }
  if (code && /^(ERR_SSL_|ERR_TLS_|CERT_|X509_)/.test(code)) {
    return { kind: 'cert_other', code, message: 'its TLS certificate or handshake was rejected' };
  }
  return { kind: 'unknown', code, message: 'the page could not be loaded' };
}

export function isCertificateFailure(kind: FetchFailureKind): boolean {
  return kind.startsWith('cert_');
}

/**
 * Classify a certificate verification code from the TLS handshake (socket.authorizationError,
 * e.g. 'CERT_HAS_EXPIRED'). Always a certificate failure: unknown codes become cert_other.
 */
export function classifyCertVerifyError(code: string): FetchFailure {
  const failure = classifyFetchError({ code });
  if (isCertificateFailure(failure.kind)) return failure;
  return { kind: 'cert_other', code, message: 'its TLS certificate was rejected' };
}

/** Safe HTTP status + API code for a failure that yields no report. */
export function httpErrorForFailure(failure: FetchFailure): {
  status: number;
  code: string;
  error: string;
} {
  switch (failure.kind) {
    case 'timeout':
      return {
        status: 504,
        code: 'TARGET_TIMEOUT',
        error: `We couldn't scan this site: ${failure.message}.`,
      };
    case 'dns':
      // Same code and wording as a DNS failure caught up front by the SSRF guard.
      return { status: 400, code: 'DNS_NOT_FOUND', error: DNS_NOT_FOUND_MESSAGE };
    case 'refused':
    case 'reset':
      return {
        status: 502,
        code: 'TARGET_UNREACHABLE',
        error: `We couldn't scan this site: ${failure.message}.`,
      };
    default:
      return {
        status: 502,
        code: 'TARGET_UNREACHABLE',
        error: `We couldn't scan this site: ${failure.message}.`,
      };
  }
}

function certFinding(
  severity: ScanFinding['severity'],
  title: string,
  description: string,
  failure: FetchFailure,
  location: string,
  remediation: string,
  ruleId: string,
): ScanFinding {
  return {
    id: randomUUID(),
    severity,
    category: 'tls',
    title,
    description,
    evidence: `Browsers and HTTPS clients rejected the certificate${failure.code ? ` (${failure.code})` : ''}.`,
    location,
    remediation,
    ruleId,
  };
}

/**
 * Finding for a certificate failure seen while loading the page. Returns null for kinds that
 * are already reported by the TLS probe rules (expiry), when the probe produced that finding.
 */
export function findingForCertFailure(
  failure: FetchFailure,
  location: string,
  opts: { alreadyReportsExpiry?: boolean } = {},
): ScanFinding | null {
  switch (failure.kind) {
    case 'cert_expired':
      if (opts.alreadyReportsExpiry) return null;
      return certFinding(
        'critical',
        'TLS certificate has expired',
        'Browsers show a full-page security warning and most API clients refuse to connect.',
        failure,
        location,
        'Renew the certificate now and automate renewal (ACME / managed certificates).',
        TLS_TRUST_RULES.expired,
      );
    case 'cert_not_yet_valid':
      return certFinding(
        'high',
        'TLS certificate is not valid yet',
        'The certificate start date is in the future (or this server clock is wrong), so clients reject it.',
        failure,
        location,
        'Re-issue the certificate and check server clocks.',
        TLS_TRUST_RULES.notYetValid,
      );
    case 'cert_self_signed':
      return certFinding(
        'high',
        'Self-signed or untrusted-root TLS certificate',
        'Visitors get a browser security warning and cannot verify they are talking to your site.',
        failure,
        location,
        "Use a certificate from a public CA (e.g. Let's Encrypt or your cloud provider's managed certificates).",
        TLS_TRUST_RULES.untrusted,
      );
    case 'cert_untrusted':
      return certFinding(
        'high',
        'TLS certificate chain cannot be verified',
        'The server does not send a complete, trusted certificate chain, so some clients reject the connection.',
        failure,
        location,
        'Serve the full chain (leaf plus intermediates) from a publicly trusted CA.',
        TLS_TRUST_RULES.untrusted,
      );
    case 'cert_hostname_mismatch':
      return certFinding(
        'high',
        'TLS certificate does not match the hostname',
        'The certificate was issued for a different domain, so browsers show a security warning.',
        failure,
        location,
        'Issue a certificate that lists this exact hostname (or a matching wildcard).',
        TLS_TRUST_RULES.hostnameMismatch,
      );
    case 'cert_other':
      return certFinding(
        'high',
        'TLS certificate was rejected',
        'HTTPS clients refuse to trust the certificate this site presents.',
        failure,
        location,
        'Check the certificate chain, validity dates and hostnames with your CA or hosting provider.',
        TLS_TRUST_RULES.rejected,
      );
    default:
      return null;
  }
}
