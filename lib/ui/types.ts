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
  ruleId?: string;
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
  /** Extra GETs the AI-readiness checks sent; not counted in pagesFetched. */
  probesFetched?: number;
  durationMs: number;
  partial?: ScanPartialInfo;
}

export interface TlsCertificateSummary {
  subject?: string;
  issuer?: string;
  /** e.g. 'EC' | 'RSA' */
  keyType: string;
  keyBits?: number;
  /** Named curve for EC keys, e.g. 'prime256v1'. */
  curve?: string;
  signatureAlgorithm?: string;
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
  version: string | null;
  pqHybrid: PqHybridStatus;
  keyExchangeGroup?: string;
  cert?: TlsCertificateSummary;
  chromeP256Distrust?: boolean;
  leafOutlivesCutoff?: boolean;
  error?: string;
}

export type AiBotPolicy = 'allowed' | 'blocked' | 'unspecified';
export type AiCheckStatus = 'pass' | 'warn' | 'fail' | 'n/a';

export interface AiReadinessCheck {
  id: string;
  label: string;
  status: AiCheckStatus;
  detail: string;
  evidence?: string;
}

/** "Agent exposure": a separate 0-100 score; it never changes the security score. */
export interface AiReadiness {
  score: number;
  checks: AiReadinessCheck[];
  bots: Record<string, AiBotPolicy>;
}

/** Signed, stateless badge token issued when both scores are at least 80. */
export interface BadgeInfo {
  token: string;
  expiresAt: string;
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
  aiReadiness?: AiReadiness;
}

export interface ScanSuccessResponse {
  success: true;
  report: ScanReport;
  /** Present only when the site earned the badge (AI-ready and security both at least 80). */
  badge?: BadgeInfo;
  /** Signed handle for POST /api/share; present only when sharing is on and the report is cached. */
  shareToken?: string;
  /** True when the report was served from the short result cache (no scan was spent). */
  cached?: boolean;
  /** ISO time the cached report was produced. */
  cachedAt?: string;
  /** True when the target reached its daily scan cap and this is its latest stored report. */
  stale?: boolean;
}

export interface ShareCreatedResponse {
  success: true;
  id: string;
  /** Site-relative path of the public page, e.g. /r/<id>. */
  path: string;
  expiresAt: string;
}

export interface ScanErrorResponse {
  success: false;
  error: string;
  code?: string;
  /** For SCANNER_BUSY: busy (many scans at once) or daily_capacity (the service's daily live-scan cap). */
  reason?: string;
}

export type ScanApiResponse = ScanSuccessResponse | ScanErrorResponse;

export type ScanUiErrorKind =
  | 'invalid_url'
  | 'rate_limit'
  | 'rate_limit_burst'
  | 'target_limit'
  | 'busy'
  | 'too_large'
  | 'denylisted'
  | 'ssrf_blocked'
  | 'dns_not_found'
  | 'timeout'
  | 'backend_unavailable'
  | 'network'
  | 'unknown';

/** Why the scanner answered "busy": too many scans at once, or the whole service's daily capacity. */
export type ScanBusyReason = 'busy' | 'daily_capacity';

export interface ScanUiError {
  kind: ScanUiErrorKind;
  message: string;
  retryAfterSeconds?: number;
  /** For kind 'busy': which kind of busy (the server's `reason`), when it said. */
  busyReason?: ScanBusyReason;
}

/**
 * One-shot handoff from the landing page's scan box to /scan, kept in sessionStorage and removed as
 * soon as it is read. There is deliberately no URL parameter that starts a scan: a shared link must
 * not spend someone else's free-scan quota.
 */
export interface ScanHandoff {
  scanUrl: string;
}
