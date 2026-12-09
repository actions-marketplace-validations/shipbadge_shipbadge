export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingCategory =
  'secret' | 'exposed_path' | 'misconfig' | 'headers' | 'tls' | 'cors' | 'info_disclosure';

export interface ScanFinding {
  id: string;
  severity: Severity;
  category: FindingCategory;
  title: string;
  description: string;
  evidence: string;
  location?: string;
  remediation: string;
}

export interface ScanPartialInfo {
  reason: string;
  message: string;
  skippedChecks?: string[];
}

export interface ScanMeta {
  scanId: string;
  targetUrl: string;
  /** Final URL scanned after redirects, when reported by the API. */
  scannedUrl?: string;
  mode: 'quick' | 'deep';
  startedAt: string;
  completedAt: string;
  pagesFetched: number;
  durationMs: number;
  partial?: ScanPartialInfo;
}

export interface TlsCertificateSummary {
  subject: string;
  issuer: string;
  /** e.g. 'EC' | 'RSA' */
  keyType: string;
  keyBits: number;
  /** Named curve for EC keys, e.g. 'prime256v1'. */
  curve?: string;
  signatureAlgorithm: string;
  notBefore: string;
  notAfter: string;
  daysUntilExpiry: number;
  lifetimeDays: number;
  /** Maximum lifetime publicly trusted CAs may issue today. */
  maxLifetimeDays: number;
  /** Hint that issuance looks automated (e.g. short-lived ACME certificates). */
  autoRenewSignal?: boolean | string;
}

/** Post-quantum hybrid key exchange status. 'unknown' means not tested, not a failure. */
export type PqHybridStatus = boolean | 'unknown';

/** TLS handshake summary; only present for https targets. */
export interface TlsSummary {
  host: string;
  port: number;
  /** e.g. 'TLSv1.3' */
  version: string;
  pqHybrid: PqHybridStatus;
  keyExchangeGroup?: string;
  cert?: TlsCertificateSummary;
  chromeP256Distrust?: boolean;
  leafOutlivesCutoff?: boolean;
  error?: string;
}

export interface ScanReport {
  meta: ScanMeta;
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    score: number;
  };
  findings: ScanFinding[];
  disclaimers: string[];
  tls?: TlsSummary;
}

export interface ScanSuccessResponse {
  success: true;
  report: ScanReport;
  /** True when the report was served from the short result cache (no scan was spent). */
  cached?: boolean;
  /** ISO time the cached report was produced. */
  cachedAt?: string;
}

export interface ScanErrorResponse {
  success: false;
  error: string;
  code?: string;
}

export type ScanApiResponse = ScanSuccessResponse | ScanErrorResponse;

export type ScanUiErrorKind =
  | 'invalid_url'
  | 'rate_limit'
  | 'rate_limit_burst'
  | 'busy'
  | 'too_large'
  | 'denylisted'
  | 'ssrf_blocked'
  | 'dns_not_found'
  | 'timeout'
  | 'backend_unavailable'
  | 'network'
  | 'unknown';

export interface ScanUiError {
  kind: ScanUiErrorKind;
  message: string;
  retryAfterSeconds?: number;
}

/**
 * One-shot handoff from the landing page's scan box to /scan, kept in sessionStorage and removed as
 * soon as it is read. There is deliberately no URL parameter that starts a scan: a shared link must
 * not spend someone else's free-scan quota.
 */
export interface ScanHandoff {
  scanUrl: string;
}
