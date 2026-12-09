import { randomUUID } from 'node:crypto';
import type {
  PqHybridStatus,
  ScanFinding,
  Severity,
  TlsCertFacts,
  TlsCertificateSummary,
  TlsChainCertFacts,
  TlsChainCertSummary,
  TlsChainFacts,
  TlsProbeResult,
  TlsSummary,
} from '../types';
import { normalizeCurveName } from '../tlsProbe';
import { TLS_TRUST_RULES } from '../scoring';

export interface TlsCheckResult {
  findings: ScanFinding[];
  summary: TlsSummary;
  /**
   * Set when the handshake's own certificate verification failed (e.g. 'CERT_HAS_EXPIRED',
   * 'ERR_TLS_CERT_ALTNAME_INVALID'). Lets the engine report a broken certificate even when the
   * page fetch never got far enough to fail on it.
   */
  trustError?: string;
}

/** IANA TLS supported-groups codepoint for hybrid X25519 + ML-KEM-768. */
export const X25519MLKEM768 = 0x11ec;

const TLS_GROUP_NAMES: Record<number, string> = {
  0x0017: 'P-256',
  0x0018: 'P-384',
  0x0019: 'P-521',
  0x001d: 'X25519',
  0x001e: 'X448',
  0x0100: 'ffdhe2048',
  0x0101: 'ffdhe3072',
  0x0102: 'ffdhe4096',
  0x0200: 'MLKEM512',
  0x0201: 'MLKEM768',
  0x0202: 'MLKEM1024',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x11ed: 'SecP384r1MLKEM1024',
};
const PQ_GROUP_IDS = new Set([0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed]);

export function tlsGroupName(id: number): string {
  return TLS_GROUP_NAMES[id] ?? `0x${id.toString(16).padStart(4, '0')}`;
}

// --- Shared guidance text ---------------------------------------------------

const NIST_IR_8547 =
  'NIST IR 8547 deprecates RSA/ECC (at every key size) after 2030 and disallows them after 2035';
const NSA_ADVISORY =
  'NSA\'s Dec 2, 2026 advisory ("Immediate Actions to Push Toward Post-Quantum")';
const NSA_SCOPE =
  'The NSA advisory is written for National Security Systems; treat it as guidance, not a legal requirement for your site.';
const QUANTUM_TIMELINE = `${NIST_IR_8547}; ${NSA_ADVISORY} urges moving now. ${NSA_SCOPE}`;

// --- CA/B Forum SC-081v3 certificate lifetime limits -------------------------

const DAY_MS = 86_400_000;
const LIFETIME_LIMITS: Array<{ from: number; label: string; maxDays: number }> = [
  { from: Date.UTC(2029, 2, 15), label: 'Mar 15, 2029', maxDays: 47 },
  { from: Date.UTC(2027, 2, 15), label: 'Mar 15, 2027', maxDays: 100 },
  { from: Date.UTC(2026, 2, 15), label: 'Mar 15, 2026', maxDays: 200 },
];
const PRE_SC081_MAX_DAYS = 398;

/** Maximum validity (days) for a publicly trusted TLS cert issued at `notBefore` (SC-081v3). */
export function maxCertLifetimeDays(notBefore: Date): number {
  const t = notBefore.getTime();
  return LIFETIME_LIMITS.find((l) => t >= l.from)?.maxDays ?? PRE_SC081_MAX_DAYS;
}

/**
 * Validity period in days as the CA/B Forum Baseline Requirements count it: notBefore through
 * notAfter inclusive (+1 second), with any partial day counting as a whole day.
 */
export function certLifetimeDays(notBefore: Date, notAfter: Date): number {
  return Math.ceil((notAfter.getTime() - notBefore.getTime() + 1000) / DAY_MS);
}

// --- Status helpers ---------------------------------------------------------

/** true/false when the handshake tells us; 'unknown' when we couldn't offer or observe ML-KEM. */
export function pqHybridStatus(probe: TlsProbeResult): PqHybridStatus {
  if (!probe.pqOffered) return 'unknown';
  if (probe.negotiatedGroupId !== undefined) return PQ_GROUP_IDS.has(probe.negotiatedGroupId);
  if (probe.negotiatedGroupName) return /mlkem/i.test(probe.negotiatedGroupName);
  // Hybrid ML-KEM key exchange only exists in TLS 1.3.
  if (probe.protocol && probe.protocol !== 'TLSv1.3') return false;
  return 'unknown';
}

function keyExchangeGroup(probe: TlsProbeResult): string | undefined {
  if (probe.negotiatedGroupId !== undefined) return tlsGroupName(probe.negotiatedGroupId);
  return probe.negotiatedGroupName ? normalizeCurveName(probe.negotiatedGroupName) : undefined;
}

const AUTO_RENEW_ISSUERS = /let'?s encrypt|zerossl|google trust services|amazon/i;

/** Hint shown instead of an auto-renew signal once the certificate has expired. */
export const EXPIRED_RENEWAL_HINT = 'Certificate has expired; renewal is not working';

/**
 * Hint about automated renewal. An expired certificate is never evidence of working automation,
 * so when `now` is past notAfter this returns EXPIRED_RENEWAL_HINT instead.
 */
export function autoRenewSignal(
  cert: TlsCertFacts,
  lifetimeDays: number,
  now?: Date,
): string | undefined {
  if (now && cert.notAfter.getTime() <= now.getTime()) return EXPIRED_RENEWAL_HINT;
  const issuer = cert.issuerOrg ?? cert.issuer ?? '';
  if (AUTO_RENEW_ISSUERS.test(issuer)) {
    return `Issued by ${issuer}, a CA normally used with automated renewal`;
  }
  if (lifetimeDays <= 100) {
    return `Short-lived certificate (${lifetimeDays} days), usually a sign of automated renewal`;
  }
  return undefined;
}

function keyLabel(cert: Pick<TlsCertFacts, 'keyType' | 'keyBits' | 'curve'>): string {
  switch (cert.keyType) {
    case 'RSA':
    case 'RSA-PSS':
    case 'DSA':
      return cert.keyBits ? `${cert.keyType} ${cert.keyBits}-bit` : cert.keyType;
    case 'EC':
      return `ECDSA ${cert.curve ?? 'unknown curve'}`;
    case 'Ed25519':
    case 'Ed448':
      return `${cert.keyType} (EdDSA)`;
    default:
      return cert.keyType;
  }
}

function formatDays(days: number): string {
  if (days < 1) return 'less than a day';
  const whole = Math.floor(days);
  return `${whole} day${whole === 1 ? '' : 's'}`;
}

function finding(
  severity: Severity,
  title: string,
  description: string,
  evidence: string,
  location: string,
  remediation: string,
): ScanFinding {
  return {
    id: randomUUID(),
    severity,
    category: 'tls',
    title,
    description,
    evidence,
    location,
    remediation,
  };
}

// --- Individual checks ------------------------------------------------------

export function tlsVersionFinding(protocol: string | null, location: string): ScanFinding | null {
  if (protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3') {
    const label = protocol === 'TLSv1' ? 'TLS 1.0' : protocol.replace('TLSv', 'TLS ');
    return finding(
      'high',
      `Outdated TLS version negotiated (${label})`,
      `The best protocol this server negotiated is ${label}, which is deprecated (RFC 8996) and rejected by modern browsers.`,
      `Negotiated ${protocol} while offering TLS 1.0–1.3.`,
      location,
      'Enable TLS 1.3 (with TLS 1.2 as a fallback) and disable TLS 1.0/1.1 in your web server, load balancer or CDN.',
    );
  }
  if (protocol === 'TLSv1.2') {
    return finding(
      'low',
      'TLS 1.3 not supported (TLS 1.2 negotiated)',
      'TLS 1.2 is still secure against classical attacks, but hybrid post-quantum key exchange requires TLS 1.3, ' +
        `and ${NSA_ADVISORY} recommends moving TLS to 1.3.`,
      'Negotiated TLSv1.2 while offering TLS 1.0–1.3.',
      location,
      'Enable TLS 1.3 in your web server or load balancer (e.g. nginx `ssl_protocols TLSv1.2 TLSv1.3;`), ' +
        `or put the site behind a CDN that already serves TLS 1.3. ${QUANTUM_TIMELINE}`,
    );
  }
  return null;
}

const PQ_REMEDIATION =
  'Upgrade to OpenSSL 3.5+ (or another TLS stack with ML-KEM) and enable X25519MLKEM768 in your TLS config ' +
  '(e.g. nginx `ssl_ecdh_curve X25519MLKEM768:X25519;`), or put the site behind a CDN like Cloudflare that already offers it. ' +
  QUANTUM_TIMELINE;

export function pqFinding(
  probe: TlsProbeResult,
  status: PqHybridStatus,
  location: string,
): ScanFinding | null {
  if (status === true) return null;
  const group = keyExchangeGroup(probe);

  if (status === 'unknown') {
    const why = probe.pqOffered
      ? 'the negotiated key-exchange group could not be read from the handshake'
      : "the scanner's TLS library cannot offer X25519MLKEM768 (needs OpenSSL 3.5+)";
    return finding(
      'info',
      'Post-quantum key exchange support not tested',
      `Hybrid post-quantum key exchange (X25519MLKEM768) could not be checked because ${why}. This is not a negative result.`,
      `Negotiated ${probe.protocol ?? 'unknown protocol'}${group ? `, key exchange ${group}` : ''}.`,
      location,
      'Re-run the scan later, or test with a PQ-capable client (e.g. OpenSSL 3.5+ `openssl s_client -groups X25519MLKEM768`).',
    );
  }

  const needs13 =
    probe.protocol && probe.protocol !== 'TLSv1.3'
      ? ' Hybrid post-quantum key exchange also requires TLS 1.3.'
      : '';
  return finding(
    'low',
    'No hybrid post-quantum key exchange (X25519MLKEM768)',
    `The server chose ${group ?? 'a classical key exchange'} even though the scanner offered hybrid X25519MLKEM768 (codepoint 0x11EC). ` +
      `Traffic recorded today could be decrypted later by a large quantum computer ("harvest now, decrypt later").${needs13} ` +
      `${NSA_ADVISORY} urges enabling hybrid post-quantum key exchange where available.`,
    `Offered X25519MLKEM768 first; negotiated ${probe.protocol ?? 'unknown protocol'} with ${group ?? 'an unreported group'}.`,
    location,
    PQ_REMEDIATION,
  );
}

/**
 * Certificate key strength. "Weak" follows NSA's Dec 2, 2026 advisory (RSA < 3072, curves other
 * than P-384/P-521, EdDSA, DSA). Keys that pass it are still RSA/ECC and so quantum-vulnerable
 * long-term under NIST IR 8547, which gets an info note.
 */
export function certKeyFinding(cert: TlsCertFacts, location: string): ScanFinding | null {
  const label = keyLabel(cert);
  const evidence = `Leaf certificate key: ${label}; signature: ${cert.signatureAlgorithm ?? 'unknown'}; issuer: ${cert.issuer ?? 'unknown'}.`;
  const reissue =
    'Reissue the certificate with RSA 3072+ or ECDSA P-384, and plan for post-quantum (ML-DSA) certificates as CAs and browsers adopt them.';

  const advisoryWarning = (reason: string) =>
    finding(
      'low',
      `Certificate key below NSA quantum-readiness guidance (${label})`,
      `${reason} It is fine against today's attackers, but ${NSA_ADVISORY} flags it for replacement.`,
      evidence,
      location,
      `${reissue} ${QUANTUM_TIMELINE}`,
    );
  const quantumNote = () =>
    finding(
      'info',
      `Certificate key is quantum-vulnerable long term (${label})`,
      `${label} meets current NSA guidance, but all RSA/ECC keys can be broken by a large quantum computer. ${NIST_IR_8547}.`,
      evidence,
      location,
      "No action needed today. Track your CA's post-quantum (ML-DSA) certificate roadmap and keep renewal automated so you can switch quickly.",
    );

  switch (cert.keyType) {
    case 'RSA':
    case 'RSA-PSS':
      if (cert.keyBits === undefined) return quantumNote();
      if (cert.keyBits < 2048) {
        return finding(
          'high',
          `Certificate uses a weak RSA key (${label})`,
          'RSA keys under 2048 bits are below the minimum for publicly trusted certificates and are considered breakable with classical computers.',
          evidence,
          location,
          reissue,
        );
      }
      if (cert.keyBits < 3072) {
        return advisoryWarning(
          'RSA keys under 3072 bits are below the base size the NSA advisory recommends.',
        );
      }
      return quantumNote();
    case 'EC':
      if (cert.curve === 'P-384' || cert.curve === 'P-521') return quantumNote();
      return advisoryWarning(
        `${cert.curve ?? 'This curve'} is not one of the curves the NSA advisory approves (P-384 or P-521).`,
      );
    case 'Ed25519':
    case 'Ed448':
      return advisoryWarning('EdDSA is not an approved algorithm under CNSA 2.0/1.0.');
    case 'DSA':
      return finding(
        'medium',
        `Certificate uses a DSA key (${label})`,
        `DSA is deprecated for new signatures (FIPS 186-5) and ${NSA_ADVISORY} lists it as not approved under CNSA 2.0/1.0.`,
        evidence,
        location,
        `${reissue} ${QUANTUM_TIMELINE}`,
      );
    default:
      return null;
  }
}

export function certLifetimeFinding(cert: TlsCertFacts, location: string): ScanFinding | null {
  const lifetimeDays = certLifetimeDays(cert.notBefore, cert.notAfter);
  const maxDays = maxCertLifetimeDays(cert.notBefore);
  if (lifetimeDays <= maxDays) return null;

  const limit = LIFETIME_LIMITS.find((l) => cert.notBefore.getTime() >= l.from);
  const rule = limit
    ? `certificates issued on or after ${limit.label} may be valid for at most ${maxDays} days`
    : `certificates issued before Mar 15, 2026 may be valid for at most ${maxDays} days`;
  return finding(
    'medium',
    `Certificate lifetime exceeds CA/B Forum limit (${lifetimeDays} > ${maxDays} days)`,
    `Under CA/B Forum ballot SC-081v3, ${rule}. Browsers can reject over-long certificates, and long lifetimes usually mean manual renewal.`,
    `notBefore ${cert.notBefore.toISOString()}, notAfter ${cert.notAfter.toISOString()} (${lifetimeDays} days); issuer: ${cert.issuer ?? 'unknown'}.`,
    location,
    "Automate renewal with ACME/Let's Encrypt (or your host's auto-SSL) and reissue with a compliant lifetime. " +
      'Limits drop to 200 days (Mar 15, 2026), 100 days (Mar 15, 2027) and 47 days (Mar 15, 2029).',
  );
}

/** Whole days left at which an expiring certificate becomes medium, and the outer limit for low. */
export const CERT_EXPIRY_MEDIUM_DAYS = 30;
export const CERT_EXPIRY_LOW_DAYS = 45;

/**
 * Expiry: expired = critical; < 7 days = high; <= 30 whole days = medium; 31-45 days = low; more
 * than 45 days = no finding. Every non-expired band is also capped at the final third of the
 * certificate's lifetime, so short-lived, automatically renewed certs (e.g. Let's Encrypt 6-day or
 * 90-day certs) aren't flagged while renewal is not even due yet: a 90-day cert is never low and
 * only turns medium below 30 days.
 */
export function certExpiryFinding(
  cert: TlsCertFacts,
  now: Date,
  location: string,
): ScanFinding | null {
  const remainingDays = (cert.notAfter.getTime() - now.getTime()) / DAY_MS;
  const wholeDaysLeft = Math.floor(remainingDays);
  const lifetimeDays = certLifetimeDays(cert.notBefore, cert.notAfter);
  const finalThird = (cert.notAfter.getTime() - cert.notBefore.getTime()) / DAY_MS / 3;
  const evidence = `notAfter ${cert.notAfter.toISOString()}; issued ${cert.notBefore.toISOString()} (${lifetimeDays}-day lifetime); issuer: ${cert.issuer ?? 'unknown'}.`;
  const remediation =
    "Renew the certificate now and automate renewal with ACME/Let's Encrypt (certbot, acme.sh, Caddy or your host's auto-SSL), with expiry monitoring.";

  if (remainingDays <= 0) {
    // Never present an expired certificate as a sign of working automation.
    return {
      ...finding(
        'critical',
        'TLS certificate has expired',
        `The certificate expired ${formatDays(-remainingDays)} ago; browsers will show a security warning. ${EXPIRED_RENEWAL_HINT}.`,
        evidence,
        location,
        remediation,
      ),
      ruleId: TLS_TRUST_RULES.expired,
    };
  }

  const renewal = autoRenewSignal(cert, lifetimeDays);
  const renewalHint = renewal
    ? ` ${renewal}, so check that your renewal job is still running.`
    : '';
  const title = `TLS certificate expires in ${formatDays(remainingDays)}`;
  if (remainingDays < Math.min(7, finalThird)) {
    return finding(
      'high',
      title,
      `The certificate expires in ${formatDays(remainingDays)}.${renewalHint}`,
      evidence,
      location,
      remediation,
    );
  }
  if (remainingDays >= finalThird || wholeDaysLeft > CERT_EXPIRY_LOW_DAYS) return null;
  if (wholeDaysLeft <= CERT_EXPIRY_MEDIUM_DAYS) {
    return finding(
      'medium',
      title,
      `The certificate expires in ${formatDays(remainingDays)}, inside the last ${CERT_EXPIRY_MEDIUM_DAYS} days when automated renewal would normally have replaced it.${renewalHint}`,
      evidence,
      location,
      remediation,
    );
  }
  return finding(
    'low',
    title,
    `The certificate expires in ${formatDays(remainingDays)}. Plan the renewal now; automated renewals usually run about ${CERT_EXPIRY_MEDIUM_DAYS} days before expiry.${renewalHint}`,
    evidence,
    location,
    remediation,
  );
}

// --- Chrome distrust of ECDSA P-256 CA keys (Chrome Security Team, Dec 3, 2026) ---

export const CHROME_P256_CA_RULE_ID = 'tls.chrome_p256_ca_distrust';
export const CHROME_P256_CA_NEXT_RENEWAL_RULE_ID = 'tls.chrome_p256_ca_next_renewal';
export const CHROME_P256_CA_UNCHECKED_RULE_ID = 'tls.chrome_p256_ca_unchecked';
export const CHROME_P256_SOURCE_URL =
  'https://blog.google/security/keeping-https-connections-safe-in-chrome/';
/** From this instant (UTC) Chrome intends to stop trusting CA keys that use ECDSA P-256. */
export const CHROME_P256_DISTRUST_DATE = new Date(Date.UTC(2027, 2, 15));
const CHROME_P256_SOURCE = `Source: Chrome Security Team, Dec 3, 2026, ${CHROME_P256_SOURCE_URL}`;

/** true when the leaf is still valid after the cutoff; false if it expires on or before; undefined if unknown. */
export function leafOutlivesChromeP256Cutoff(
  notAfter: Date | undefined | null,
): boolean | undefined {
  if (!notAfter) return undefined;
  return notAfter.getTime() > CHROME_P256_DISTRUST_DATE.getTime();
}

/** Finding wording for the Chrome P-256 CA distrust: future tense before Mar 15, 2027, past tense from then on. */
export function chromeP256Wording(now: Date) {
  const inEffect = now.getTime() >= CHROME_P256_DISTRUST_DATE.getTime();
  const stop = inEffect ? 'stopped trusting' : 'will stop trusting';
  return {
    inEffect,
    title: `Chrome ${stop} this certificate on March 15, 2027 (chains to a P-256 CA)`,
    description: (caNames: string) =>
      `Chrome ${stop} this certificate on March 15, 2027 because it chains to a P-256 CA (${caNames}). ` +
      `Visitors ${inEffect ? 'see' : 'will see'} a full-page warning.`,
    /** The "Also consider" advice only names what applies: a P-256 server key, missing hybrid PQ. */
    remediation: (also: { serverKeyP256: boolean; noPqHybrid: boolean }) => {
      const extras = [
        also.serverKeyP256 ? 'moving your server key off P-256' : '',
        also.noPqHybrid ? 'enabling X25519MLKEM768' : '',
      ].filter(Boolean);
      return (
        `Get a replacement certificate from a CA that doesn't use a P-256 key (ideally CNSA 1.0 compliant) ${inEffect ? 'now' : 'before then'}, ` +
        'and check with your CA or hosting provider.' +
        (extras.length ? ` Also consider ${extras.join(' and ')}.` : '')
      );
    },
  };
}

/** ECDSA P-256 only (the probe normalizes prime256v1/secp256r1 to 'P-256'); not P-384/P-521/RSA/EdDSA. */
const isP256 = (c: Pick<TlsCertFacts, 'keyType' | 'curve'>) =>
  c.keyType === 'EC' && c.curve === 'P-256';

const caLabel = (c: TlsChainCertFacts) =>
  `${c.subject ?? 'unnamed CA'} (${c.source === 'served' ? 'served' : 'trust-store'} ${c.role}, ${keyLabel(c)})`;

/** true/false when the chain answers it; undefined when it can't be determined (never a false pass). */
export function chromeP256DistrustStatus(chain: TlsChainFacts | undefined): boolean | undefined {
  if (!chain) return undefined;
  if (chain.certs.some(isP256)) return true;
  return chain.rootResolved ? false : undefined;
}

/**
 * Chrome's distrust of ECDSA P-256 CA keys (served intermediates and the root). This is about CA
 * keys only; the leaf key has its own, separate check (certKeyFinding). High when any CA key is
 * P-256 and the leaf is valid past March 15, 2027; a low renewal note when a P-256 CA is present
 * but the leaf expires on or before that date; otherwise nothing, except an info note when the
 * chain or its root could not be checked.
 */
export function chromeP256CaFinding(
  probe: TlsProbeResult,
  now: Date,
  location: string,
): ScanFinding | null {
  const chain = probe.chain;
  if (!chain) {
    return {
      ...finding(
        'info',
        'Chrome P-256 CA check could not run',
        'The certificate chain could not be read from the handshake, so the scanner could not check whether it chains to a P-256 CA, which Chrome stops trusting on March 15, 2027. This is not a pass or a fail.',
        `Handshake with ${location} completed${probe.cert ? '' : ' without a readable certificate'}, but the CA chain was not available. ${CHROME_P256_SOURCE}`,
        location,
        'Re-run the scan, or inspect the chain with `openssl s_client -showcerts` and ask your CA whether any CA key in it uses ECDSA P-256.',
      ),
      ruleId: CHROME_P256_CA_UNCHECKED_RULE_ID,
    };
  }

  const chainText = chain.certs.length
    ? chain.certs.map((c, i) => `${i + 1}. ${caLabel(c)}`).join(' → ')
    : 'none';
  const hits = chain.certs.flatMap((c, i) => (isP256(c) ? [{ c, position: i + 1 }] : []));

  if (hits.length) {
    const wording = chromeP256Wording(now);
    const names = [...new Set(hits.map(({ c }) => c.subject ?? 'unnamed CA'))].join(', ');
    const keys = hits
      .map(
        ({ c, position }) =>
          `${c.subject ?? 'unnamed CA'} (chain position ${position} above the leaf, ${c.source} ${c.role}, curve ${c.curve})`,
      )
      .join('; ');
    const incomplete = chain.rootResolved
      ? ''
      : ' Root CA not found, so the chain shown is incomplete.';
    const notAfter = probe.cert?.notAfter;
    const evidence =
      `P-256 CA key${hits.length > 1 ? 's' : ''}: ${keys}. Chain above the leaf: ${chainText}.${incomplete}` +
      (notAfter ? ` Leaf notAfter ${notAfter.toISOString()}.` : '') +
      ` ${CHROME_P256_SOURCE}`;
    const also = {
      serverKeyP256: probe.cert ? isP256(probe.cert) : false,
      noPqHybrid: pqHybridStatus(probe) !== true,
    };

    if (leafOutlivesChromeP256Cutoff(notAfter) !== true) {
      const expiry = !notAfter
        ? 'The current certificate expiry could not be read.'
        : notAfter.getTime() < CHROME_P256_DISTRUST_DATE.getTime()
          ? `The current certificate expires ${notAfter.toISOString().slice(0, 10)}, before then.`
          : `The current certificate expires ${notAfter.toISOString().slice(0, 10)}, on the cutoff date.`;
      const extras = [
        also.serverKeyP256 ? 'moving your server key off P-256' : '',
        also.noPqHybrid ? 'enabling X25519MLKEM768' : '',
      ].filter(Boolean);
      return {
        ...finding(
          'low',
          'Your next certificate will need a non-P-256 certificate authority',
          `Chrome stops trusting P-256 CA keys on March 15, 2027. ${expiry} ` +
            `Your next certificate will need to come from a CA that doesn't use a P-256 key (this chain currently uses ${names}).`,
          evidence,
          location,
          "When you renew, get a certificate from a CA that doesn't use a P-256 key (ideally CNSA 1.0 compliant), and check with your CA or hosting provider." +
            (extras.length ? ` Also consider ${extras.join(' and ')}.` : ''),
        ),
        ruleId: CHROME_P256_CA_NEXT_RENEWAL_RULE_ID,
      };
    }

    return {
      ...finding(
        'high',
        wording.title,
        wording.description(names),
        evidence,
        location,
        wording.remediation(also),
      ),
      ruleId: CHROME_P256_CA_RULE_ID,
    };
  }

  if (!chain.rootResolved) {
    const top = chain.certs[chain.certs.length - 1];
    const looked = top
      ? `Top served CA ${top.subject ?? 'unnamed CA'} is issued by ${top.issuer ?? 'an unnamed CA'}`
      : `The server sent no CA certificate that issued the leaf; the leaf is issued by ${probe.cert?.issuer ?? 'an unnamed CA'}`;
    const seen = top
      ? 'The served CA certificates do not use P-256, but the unseen root key could, and Chrome stops trusting P-256 CA keys on March 15, 2027.'
      : 'No intermediate CA certificate was served either, so no CA key could be checked against Chrome distrusting P-256 CA keys on March 15, 2027.';
    return {
      ...finding(
        'info',
        'Chrome P-256 CA check incomplete (root CA not found)',
        `Root CA not in served chain and not found in trust store; could not check it. ${seen}`,
        `${looked}, which is not in the scanner's bundled root store. Served CA chain: ${chainText}. ${CHROME_P256_SOURCE}`,
        location,
        'Make sure the server sends its full intermediate chain, then re-run the scan. Your CA or hosting provider can confirm whether any CA key in your chain uses ECDSA P-256.',
      ),
      ruleId: CHROME_P256_CA_UNCHECKED_RULE_ID,
    };
  }
  return null;
}

// --- Entry points -----------------------------------------------------------

function wholeDaysUntilExpiry(remainingDays: number): number {
  return remainingDays < 0 ? Math.min(-1, Math.trunc(remainingDays)) : Math.floor(remainingDays);
}

function certSummary(cert: TlsCertFacts, now: Date): TlsCertificateSummary {
  const lifetimeDays = certLifetimeDays(cert.notBefore, cert.notAfter);
  const remainingDays = (cert.notAfter.getTime() - now.getTime()) / DAY_MS;
  return {
    subject: cert.subject,
    issuer: cert.issuer,
    keyType: cert.keyType,
    keyBits: cert.keyBits,
    curve: cert.curve,
    signatureAlgorithm: cert.signatureAlgorithm,
    notBefore: cert.notBefore.toISOString(),
    notAfter: cert.notAfter.toISOString(),
    daysUntilExpiry: wholeDaysUntilExpiry(remainingDays),
    lifetimeDays,
    maxLifetimeDays: maxCertLifetimeDays(cert.notBefore),
    autoRenewSignal: autoRenewSignal(cert, lifetimeDays, now),
  };
}

function chainCertSummary(c: TlsChainCertFacts): TlsChainCertSummary {
  const { subject, issuer, keyType, keyBits, curve, role, source } = c;
  return { subject, issuer, keyType, keyBits, curve, role, source };
}

/** Turn one TLS handshake into findings plus the structured report.tls summary. */
export function analyzeTlsProbe(probe: TlsProbeResult, now: Date = new Date()): TlsCheckResult {
  const location = `${probe.host}:${probe.port}`;
  const pqHybrid = pqHybridStatus(probe);
  const findings: ScanFinding[] = [];
  const add = (f: ScanFinding | null) => {
    if (f) findings.push(f);
  };

  add(tlsVersionFinding(probe.protocol, location));
  add(pqFinding(probe, pqHybrid, location));
  if (probe.cert) {
    add(certKeyFinding(probe.cert, location));
    add(certLifetimeFinding(probe.cert, location));
    add(certExpiryFinding(probe.cert, now, location));
  }
  add(chromeP256CaFinding(probe, now, location));

  return {
    findings,
    ...(probe.authorized === false
      ? { trustError: probe.authorizationError ?? 'UNKNOWN_VERIFY_ERROR' }
      : {}),
    summary: {
      host: probe.host,
      port: probe.port,
      version: probe.protocol,
      pqHybrid,
      keyExchangeGroup: keyExchangeGroup(probe),
      cert: probe.cert ? certSummary(probe.cert, now) : undefined,
      chain: probe.chain?.certs.map(chainCertSummary),
      chainComplete: probe.chain?.rootResolved,
      chromeP256Distrust: chromeP256DistrustStatus(probe.chain),
      leafOutlivesCutoff: leafOutlivesChromeP256Cutoff(probe.cert?.notAfter),
    },
  };
}

/** A failed probe never fails the scan: it becomes one info finding. */
export function tlsProbeFailure(target: URL, error: unknown): TlsCheckResult {
  const port = target.port ? Number(target.port) : 443;
  const message = (error instanceof Error ? error.message : String(error)).slice(0, 200);
  return {
    findings: [
      finding(
        'info',
        'TLS check could not complete',
        'The TLS & quantum-readiness handshake did not complete, so protocol, post-quantum and certificate checks were skipped. The rest of the scan ran normally.',
        `Handshake with ${target.hostname}:${port} failed: ${message}`,
        `${target.hostname}:${port}`,
        'Re-run the scan; if it keeps failing, confirm the host accepts TLS connections on this port.',
      ),
    ],
    summary: { host: target.hostname, port, version: null, pqHybrid: 'unknown', error: message },
  };
}
