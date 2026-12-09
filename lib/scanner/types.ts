export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ScanFinding {
  id: string;
  severity: Severity;
  category:
    'secret' | 'exposed_path' | 'misconfig' | 'headers' | 'tls' | 'cors' | 'info_disclosure';
  title: string;
  description: string;
  evidence: string;
  location?: string;
  remediation: string;
  /** Stable rule identifier (set by rules that need one, e.g. 'tls.chrome_p256_ca_distrust'). */
  ruleId?: string;
}

export interface ScanMeta {
  scanId: string;
  /** The URL that was requested (normalised). */
  targetUrl: string;
  /**
   * The URL that was actually scanned and scored: targetUrl after redirects (e.g. http://github.com/
   * -> https://github.com/). Equals targetUrl when there was no redirect or the page did not load.
   */
  scannedUrl?: string;
  mode: 'quick' | 'deep';
  startedAt: string;
  completedAt: string;
  pagesFetched: number;
  /** Extra GETs the AI-readiness checks sent (llms.txt, sitemap, schema, manifest); not counted in pagesFetched. */
  probesFetched?: number;
  durationMs: number;
  /** Present when some checks could not run (e.g. the page could not be loaded over HTTPS). */
  partial?: ScanPartial;
}

export interface ScanPartial {
  /** Machine-readable reason, e.g. 'cert_expired'. */
  reason: string;
  /** Friendly, user-facing explanation. */
  message: string;
  /** Checks that did not run. */
  skippedChecks: string[];
}

/** Hybrid post-quantum key exchange: true/false, or 'unknown' when the scanner could not test it. */
export type PqHybridStatus = boolean | 'unknown';

/** Leaf-certificate facts as read by the TLS probe (normalized, runtime-independent). */
export interface TlsCertFacts {
  subject?: string;
  issuer?: string;
  /** Issuer organization (O=), used for auto-renew hints. */
  issuerOrg?: string;
  /** 'RSA' | 'RSA-PSS' | 'EC' | 'Ed25519' | 'Ed448' | 'DSA' | other runtime key type */
  keyType: string;
  /** RSA/DSA modulus bits, or EC field size. */
  keyBits?: number;
  /** Normalized EC curve name, e.g. 'P-256', 'P-384', 'P-521', 'secp256k1'. */
  curve?: string;
  signatureAlgorithm?: string;
  notBefore: Date;
  notAfter: Date;
}

export type TlsChainRole = 'intermediate' | 'root';
export type TlsChainSource = 'served' | 'trust-store';

/** One CA certificate above the leaf, normalized like the leaf (TlsCertFacts). */
export interface TlsChainCertFacts {
  /** Subject CN, falling back to O (plus the OU when the CN is just the org name, e.g. GlobalSign roots). */
  subject?: string;
  issuer?: string;
  keyType: string;
  keyBits?: number;
  curve?: string;
  signatureAlgorithm?: string;
  selfSigned: boolean;
  role: TlsChainRole;
  /** 'served' = sent by the server; 'trust-store' = root found in the scanner's bundled root store. */
  source: TlsChainSource;
}

export interface TlsChainFacts {
  /**
   * CA certificates above the leaf, linked by issuance from the leaf upward (root last). Empty for
   * a self-signed leaf or when the server sent no CA certificate that issued the leaf.
   */
  certs: TlsChainCertFacts[];
  /** Whether the chain reached a root: served, found in the bundled trust store, or a self-signed leaf. */
  rootResolved: boolean;
}

/** Raw result of one TLS handshake against the target. */
export interface TlsProbeResult {
  host: string;
  port: number;
  /** Negotiated protocol as reported by Node, e.g. 'TLSv1.3', 'TLSv1.2', 'TLSv1.1', 'TLSv1'. */
  protocol: string | null;
  /** Whether the local runtime could offer X25519MLKEM768 in the ClientHello. */
  pqOffered: boolean;
  /** Negotiated key-exchange group codepoint from the ServerHello key_share (TLS 1.3), if parsed. */
  negotiatedGroupId?: number;
  /** Negotiated group name from socket.getEphemeralKeyInfo(), if reported. */
  negotiatedGroupName?: string;
  cert: TlsCertFacts | null;
  /** CA chain above the leaf; undefined when the probe could not read it. */
  chain?: TlsChainFacts;
  /**
   * Certificate verification done during the handshake (same trust store and hostname check as
   * an HTTPS client): true when trusted, false when not, undefined when not checked.
   */
  authorized?: boolean;
  /** Why verification failed, e.g. 'CERT_HAS_EXPIRED', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'ERR_TLS_CERT_ALTNAME_INVALID'. */
  authorizationError?: string;
}

export type TlsProbeFn = (target: URL, options: { timeoutMs: number }) => Promise<TlsProbeResult>;

export interface TlsCertificateSummary {
  subject?: string;
  issuer?: string;
  keyType: string;
  keyBits?: number;
  curve?: string;
  signatureAlgorithm?: string;
  notBefore: string;
  notAfter: string;
  daysUntilExpiry: number;
  lifetimeDays: number;
  /** CA/B Forum SC-081v3 maximum lifetime for a certificate issued on notBefore. */
  maxLifetimeDays: number;
  autoRenewSignal?: string;
}

export interface TlsChainCertSummary {
  subject?: string;
  issuer?: string;
  keyType: string;
  keyBits?: number;
  curve?: string;
  role: TlsChainRole;
  source: TlsChainSource;
}

export interface TlsSummary {
  host: string;
  port: number;
  version: string | null;
  pqHybrid: PqHybridStatus;
  keyExchangeGroup?: string;
  cert?: TlsCertificateSummary;
  /** CA certificates above the leaf (served intermediates, then the root). Absent if the chain could not be read. */
  chain?: TlsChainCertSummary[];
  /** false when the root CA was neither served nor found in the scanner's trust store. */
  chainComplete?: boolean;
  /**
   * true when a CA key in the chain is ECDSA P-256 (Chrome distrusts these from Mar 15, 2027);
   * false when the full chain was checked and none is; absent when it could not be determined.
   */
  chromeP256Distrust?: boolean;
  /**
   * true when the leaf notAfter is after 2027-03-15T00:00:00Z; false when it expires on or
   * before that instant; absent when the leaf could not be read.
   */
  leafOutlivesCutoff?: boolean;
  /** Set when the TLS probe itself failed (the rest of the scan still ran). */
  error?: string;
}

export type AiBotPolicy = 'allowed' | 'blocked' | 'unspecified';

export type AiCheckId =
  | 'crawler_policy'
  | 'llms_txt'
  | 'content_without_js'
  | 'sitemap'
  | 'structured_data'
  | 'api_schema'
  | 'agent_discovery';

export type AiCheckStatus = 'pass' | 'warn' | 'fail' | 'n/a';

export interface AiReadinessCheck {
  id: AiCheckId;
  label: string;
  status: AiCheckStatus;
  /** One line a person can read: what was seen and what it means for AI agents. */
  detail: string;
  /** Short description of what was observed (never a copy of a response body). */
  evidence?: string;
}

/**
 * "Agent exposure": what AI agents can see on the site. A separate 0-100 score that never changes
 * the security score; the security findings behind checks 2, 6 and 7 also appear in `findings`.
 */
export interface AiReadinessSummary {
  score: number;
  checks: AiReadinessCheck[];
  /** Per-bot robots.txt policy for `/` (GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot and `*`). */
  bots: Record<string, AiBotPolicy>;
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
  /** TLS & quantum-readiness summary; present for https targets. */
  tls?: TlsSummary;
  /** AI-readiness ("agent exposure") score and checks; absent on partial scans. */
  aiReadiness?: AiReadinessSummary;
}

import type { DnsResolver } from './rules/dnsHygiene';

export interface ScanEngineOptions {
  mode: 'quick' | 'deep';
  maxPages?: number;
  maxResponseBytes?: number;
  fetchTimeoutMs?: number;
  /** TLS handshake probe; defaults to the real network probe. Injected in tests. */
  tlsProbe?: TlsProbeFn;
  /** Per TLS handshake attempt (default 6 s). */
  tlsTimeoutMs?: number;
  /** Whole-scan time budget (default SCAN_DEADLINE_MS, 18 s). */
  deadlineMs?: number;
  /** robots.txt time limit; on timeout the scan proceeds (default 3 s). */
  robotsTimeoutMs?: number;
  /** Page fetch: start a parallel attempt when none has response headers after this (default 2.5 s). */
  pageHedgeMs?: number;
  /** DNS resolver for the email/DNS hygiene checks; defaults to the system resolver. Injected in tests. */
  dnsResolver?: DnsResolver;
}
