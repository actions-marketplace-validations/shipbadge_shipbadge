import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { generateKeyPairSync, sign, X509Certificate, type KeyObject } from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { AddressInfo } from 'node:net';
import type { ScanFinding, TlsCertFacts, TlsProbeResult } from '../lib/scanner/types';
import {
  analyzeTlsProbe,
  autoRenewSignal,
  certExpiryFinding,
  certKeyFinding,
  certLifetimeDays,
  certLifetimeFinding,
  EXPIRED_RENEWAL_HINT,
  maxCertLifetimeDays,
  pqFinding,
  pqHybridStatus,
  tlsProbeFailure,
  tlsVersionFinding,
  X25519MLKEM768,
} from '../lib/scanner/rules/tls';
import {
  certFactsFromX509,
  certSignatureAlgorithm,
  localRuntimeSupportsMlKem,
  parseServerHello,
  probeTls,
} from '../lib/scanner/tlsProbe';
import { resolvePublicAddresses, SsrfBlockedError } from '../lib/scanner/ssrf';
import { runExposureScan } from '../lib/scanner/engine';

// Lets loopback tests point the real probe at 127.0.0.1 (normally blocked by the SSRF guard).
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, resolvePublicAddresses: vi.fn(actual.resolvePublicAddresses) };
});
const actualSsrf =
  await vi.importActual<typeof import('../lib/scanner/ssrf')>('../lib/scanner/ssrf');
const mockedResolve = vi.mocked(resolvePublicAddresses);

const DAY = 86_400_000;
const LOC = 'example.com:443';
const utc = (iso: string) => new Date(`${iso}Z`);
const addDays = (d: Date, days: number) => new Date(d.getTime() + days * DAY);

function certFacts(overrides: Partial<TlsCertFacts> = {}): TlsCertFacts {
  const notBefore = overrides.notBefore ?? utc('2026-11-01T00:00:00');
  return {
    subject: 'example.com',
    issuer: "E7 (Let's Encrypt)",
    issuerOrg: "Let's Encrypt",
    keyType: 'EC',
    curve: 'P-384',
    keyBits: 384,
    signatureAlgorithm: 'ecdsa-with-SHA384',
    notBefore,
    // Let's Encrypt style: 90 days minus one second.
    notAfter: new Date(notBefore.getTime() + 90 * DAY - 1000),
    ...overrides,
  };
}

function probeResult(overrides: Partial<TlsProbeResult> = {}): TlsProbeResult {
  return {
    host: 'example.com',
    port: 443,
    protocol: 'TLSv1.3',
    pqOffered: true,
    negotiatedGroupId: X25519MLKEM768,
    cert: certFacts(),
    // Complete, non-P-256 chain (E7 → ISRG Root X2) so the Chrome P-256 CA check adds nothing here.
    chain: {
      certs: [
        {
          subject: 'E7',
          issuer: 'ISRG Root X2 (Internet Security Research Group)',
          keyType: 'EC',
          curve: 'P-384',
          keyBits: 384,
          selfSigned: false,
          role: 'intermediate',
          source: 'served',
        },
        {
          subject: 'ISRG Root X2',
          issuer: 'ISRG Root X2 (Internet Security Research Group)',
          keyType: 'EC',
          curve: 'P-384',
          keyBits: 384,
          selfSigned: true,
          role: 'root',
          source: 'trust-store',
        },
      ],
      rootResolved: true,
    },
    ...overrides,
  };
}

const QUANTUM_CITATIONS = [
  /NIST IR 8547/,
  /Dec 2, 2026/,
  /National Security Systems/,
  /not a legal requirement/,
];
function expectQuantumCitations(text: string) {
  for (const re of QUANTUM_CITATIONS) expect(text).toMatch(re);
}

// ---------------------------------------------------------------------------
// Minimal DER/X.509 builder so tests can mint throwaway self-signed certs in memory
// (no key material is committed to the repo).
// ---------------------------------------------------------------------------

function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}
const seq = (...parts: Buffer[]) => der(0x30, ...parts);
function oid(dotted: string): Buffer {
  const arcs = dotted.split('.').map(Number);
  const bytes = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const enc = [arc & 0x7f];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128))
      enc.unshift((v & 0x7f) | 0x80);
    bytes.push(...enc);
  }
  return der(0x06, Buffer.from(bytes));
}
const dn = (org: string, cn: string) =>
  seq(
    der(0x31, seq(oid('2.5.4.10'), der(0x0c, Buffer.from(org)))),
    der(0x31, seq(oid('2.5.4.3'), der(0x0c, Buffer.from(cn)))),
  );
const utcTime = (d: Date) =>
  der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));

type TestKey = 'ec-p256' | 'ec-p384' | 'rsa-2048' | 'ed25519';
const SIG_ALGS: Record<TestKey, { alg: Buffer; hash: string | null }> = {
  'ec-p256': { alg: seq(oid('1.2.840.10045.4.3.2')), hash: 'sha256' },
  'ec-p384': { alg: seq(oid('1.2.840.10045.4.3.3')), hash: 'sha384' },
  'rsa-2048': { alg: seq(oid('1.2.840.113549.1.1.11'), der(0x05)), hash: 'sha256' },
  ed25519: { alg: seq(oid('1.3.101.112')), hash: null },
};

function makeKey(kind: TestKey): { privateKey: KeyObject; publicKey: KeyObject } {
  switch (kind) {
    case 'ec-p256':
      return generateKeyPairSync('ec', { namedCurve: 'P-256' });
    case 'ec-p384':
      return generateKeyPairSync('ec', { namedCurve: 'P-384' });
    case 'rsa-2048':
      return generateKeyPairSync('rsa', { modulusLength: 2048 });
    case 'ed25519':
      return generateKeyPairSync('ed25519');
  }
}

/** Self-signed X.509 v1 certificate (PEM) plus its private key (PEM). */
function selfSignedCert(kind: TestKey, notBefore: Date, notAfter: Date) {
  const { privateKey, publicKey } = makeKey(kind);
  const { alg, hash } = SIG_ALGS[kind];
  const name = dn('Deploylens Test', 'Test CA R1');
  const tbs = seq(
    der(0x02, Buffer.from([0x01])),
    alg,
    name,
    seq(utcTime(notBefore), utcTime(notAfter)),
    dn('Deploylens Test', 'tls-probe.test'),
    publicKey.export({ type: 'spki', format: 'der' }),
  );
  const signature = sign(hash, tbs, privateKey);
  const certDer = seq(tbs, alg, der(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const b64 = certDer
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n');
  return {
    der: certDer,
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
  };
}

// ---------------------------------------------------------------------------
// Raw TLS record builders for ServerHello parsing
// ---------------------------------------------------------------------------

const HRR_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
  'hex',
);

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}
function extension(type: number, data: Buffer): Buffer {
  return Buffer.concat([u16(type), u16(data.length), data]);
}
function serverHelloMessage(opts: {
  group?: number;
  version?: number;
  hrr?: boolean;
  extensions?: boolean;
}): Buffer {
  const exts: Buffer[] = [];
  if (opts.version !== undefined) exts.push(extension(0x002b, u16(opts.version)));
  if (opts.group !== undefined) {
    // HRR key_share carries just the selected group; ServerHello carries group + key_exchange.
    exts.push(
      extension(
        0x0033,
        opts.hrr
          ? u16(opts.group)
          : Buffer.concat([u16(opts.group), u16(4), Buffer.alloc(4, 0xab)]),
      ),
    );
  }
  const extBlock =
    opts.extensions === false
      ? Buffer.alloc(0)
      : Buffer.concat([u16(Buffer.concat(exts).length), ...exts]);
  const body = Buffer.concat([
    u16(0x0303),
    opts.hrr ? HRR_RANDOM : Buffer.alloc(32, 0x11),
    Buffer.from([32]),
    Buffer.alloc(32, 0x22),
    u16(0x1301),
    Buffer.from([0]),
    extBlock,
  ]);
  const len = Buffer.alloc(3);
  len.writeUIntBE(body.length, 0, 3);
  return Buffer.concat([Buffer.from([2]), len, body]);
}
function record(type: number, payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from([type, 0x03, 0x03]), u16(payload.length), payload]);
}
const CCS = record(20, Buffer.from([1]));
const ENCRYPTED = record(23, Buffer.alloc(40, 0x99));

// ===========================================================================

describe('TLS rule: certificate lifetime limits (CA/B Forum SC-081v3)', () => {
  it.each([
    ['2025-06-01T00:00:00', 398],
    ['2026-03-14T23:59:59', 398],
    ['2026-03-15T00:00:00', 200],
    ['2027-03-14T23:59:59', 200],
    ['2027-03-15T00:00:00', 100],
    ['2029-03-14T23:59:59', 100],
    ['2029-03-15T00:00:00', 47],
    ['2031-01-01T00:00:00', 47],
  ])('cert issued %s may live at most %i days', (issued, max) => {
    expect(maxCertLifetimeDays(utc(issued))).toBe(max);
  });

  it('counts lifetime inclusively like the Baseline Requirements', () => {
    const nb = utc('2026-11-01T00:00:00');
    expect(certLifetimeDays(nb, new Date(nb.getTime() + 90 * DAY - 1000))).toBe(90);
    expect(certLifetimeDays(nb, new Date(nb.getTime() + 90 * DAY))).toBe(91);
  });

  it.each([
    ['2026-03-14T12:00:00', 398],
    ['2026-03-15T00:00:00', 200],
    ['2027-03-15T00:00:00', 100],
    ['2029-03-15T00:00:00', 47],
  ])('issued %s: %i days is compliant, one more day is flagged', (issued, max) => {
    const notBefore = utc(issued);
    const ok = certFacts({ notBefore, notAfter: new Date(notBefore.getTime() + max * DAY - 1000) });
    expect(certLifetimeFinding(ok, LOC)).toBeNull();

    const tooLong = certFacts({
      notBefore,
      notAfter: new Date(notBefore.getTime() + (max + 1) * DAY - 1000),
    });
    const f = certLifetimeFinding(tooLong, LOC);
    expect(f).not.toBeNull();
    expect(f!.severity).toBe('medium');
    expect(f!.category).toBe('tls');
    expect(f!.title).toContain(`${max + 1} > ${max} days`);
    expect(f!.description).toContain('SC-081v3');
    expect(f!.remediation).toMatch(/ACME\/Let's Encrypt/);
  });

  it('a 300-day cert issued just before Mar 15 2026 is still within the old 398-day limit', () => {
    const notBefore = utc('2026-03-14T00:00:00');
    expect(
      certLifetimeFinding(certFacts({ notBefore, notAfter: addDays(notBefore, 300) }), LOC),
    ).toBeNull();
  });

  it('the same 300-day cert issued on Mar 15 2026 is over the 200-day limit', () => {
    const notBefore = utc('2026-03-15T00:00:00');
    expect(
      certLifetimeFinding(certFacts({ notBefore, notAfter: addDays(notBefore, 300) }), LOC)
        ?.severity,
    ).toBe('medium');
  });
});

describe('TLS rule: certificate expiry', () => {
  const notBefore = utc('2026-09-01T00:00:00');
  const cert90 = certFacts({
    notBefore,
    notAfter: new Date(notBefore.getTime() + 90 * DAY - 1000),
  });
  const at = (cert: TlsCertFacts, daysLeft: number) =>
    new Date(cert.notAfter.getTime() - daysLeft * DAY);

  it('expired certificate is critical', () => {
    const f = certExpiryFinding(cert90, at(cert90, -3), LOC);
    expect(f?.severity).toBe('critical');
    expect(f?.title).toBe('TLS certificate has expired');
    expect(f?.description).toContain('3 days ago');
  });

  it('expiring exactly now counts as expired', () => {
    expect(certExpiryFinding(cert90, at(cert90, 0), LOC)?.severity).toBe('critical');
  });

  it('< 7 days left is high', () => {
    expect(certExpiryFinding(cert90, at(cert90, 6.9), LOC)?.severity).toBe('high');
    expect(certExpiryFinding(cert90, at(cert90, 0.5), LOC)?.title).toContain('less than a day');
  });

  it('exactly 7 days left drops to medium', () => {
    expect(certExpiryFinding(cert90, at(cert90, 7), LOC)?.severity).toBe('medium');
  });

  it('< 30 days left on a 90-day cert is medium; 30+ days is fine (a 90-day cert is never low)', () => {
    expect(certExpiryFinding(cert90, at(cert90, 29.5), LOC)?.severity).toBe('medium');
    expect(certExpiryFinding(cert90, at(cert90, 30), LOC)).toBeNull();
    expect(certExpiryFinding(cert90, at(cert90, 40), LOC)).toBeNull();
    expect(certExpiryFinding(cert90, at(cert90, 60), LOC)).toBeNull();
  });

  describe('long-lived certificate: medium <= 30 days, low 31-45 days, nothing beyond 45', () => {
    const nb = utc('2025-06-01T00:00:00');
    const cert398 = certFacts({
      notBefore: nb,
      notAfter: new Date(nb.getTime() + 398 * DAY - 1000),
    });

    it.each([
      [30.5, 'medium'],
      [30, 'medium'],
      [15, 'medium'],
      [7, 'medium'],
      [31, 'low'],
      [38, 'low'],
      [45.9, 'low'],
    ])('%s days left -> %s', (days, severity) => {
      expect(certExpiryFinding(cert398, at(cert398, days), LOC)?.severity).toBe(severity);
    });

    it.each([46, 61, 103, 132])(
      '%s days left -> no finding (was medium in the final third before)',
      (days) => {
        expect(certExpiryFinding(cert398, at(cert398, days), LOC)).toBeNull();
      },
    );

    it('keeps high below 7 days', () => {
      expect(certExpiryFinding(cert398, at(cert398, 6.5), LOC)?.severity).toBe('high');
    });

    it('low finding says when renewal is due', () => {
      const f = certExpiryFinding(cert398, at(cert398, 40), LOC);
      expect(f?.title).toBe('TLS certificate expires in 40 days');
      expect(f?.description).toMatch(/30 days before expiry/);
    });
  });

  it('short-lived auto-renewed certs are not flagged for most of their life', () => {
    const nb = utc('2026-11-01T00:00:00');
    const sixDay = certFacts({ notBefore: nb, notAfter: new Date(nb.getTime() + 6 * DAY - 1000) });
    expect(certExpiryFinding(sixDay, at(sixDay, 5), LOC)).toBeNull();
    expect(certExpiryFinding(sixDay, at(sixDay, 2.5), LOC)).toBeNull();
    expect(certExpiryFinding(sixDay, at(sixDay, 1.5), LOC)?.severity).toBe('high');

    const fortyFive = certFacts({
      notBefore: nb,
      notAfter: new Date(nb.getTime() + 45 * DAY - 1000),
    });
    expect(certExpiryFinding(fortyFive, at(fortyFive, 20), LOC)).toBeNull();
    expect(certExpiryFinding(fortyFive, at(fortyFive, 10), LOC)?.severity).toBe('medium');
    expect(certExpiryFinding(fortyFive, at(fortyFive, 5), LOC)?.severity).toBe('high');
  });

  it('mentions the auto-renew signal so users check their renewal job', () => {
    const f = certExpiryFinding(cert90, at(cert90, 3), LOC);
    expect(f?.description).toMatch(/Let's Encrypt.*renewal/);
    expect(f?.remediation).toMatch(/ACME\/Let's Encrypt/);
  });

  it('never calls an expired certificate a sign of automated renewal', () => {
    // expired.badssl.com: a short-lived certificate that expired in 2015.
    const nb = utc('2015-04-09T00:00:00');
    const shortLived = certFacts({
      notBefore: nb,
      notAfter: utc('2015-04-12T23:59:59'),
      issuerOrg: 'COMODO',
      issuer: 'X (COMODO)',
    });
    const now = utc('2026-12-05T00:00:00');
    for (const cert of [shortLived, cert90]) {
      const f = certExpiryFinding(cert, now, LOC)!;
      expect(f.severity).toBe('critical');
      expect(f.ruleId).toBe('tls.cert_expired');
      expect(f.description).toContain('Certificate has expired; renewal is not working');
      expect(f.description).not.toMatch(
        /sign of automated renewal|normally used with automated renewal/,
      );
    }
    const { summary } = analyzeTlsProbe(probeResult({ cert: shortLived }), now);
    expect(summary.cert?.daysUntilExpiry).toBeLessThan(0);
    expect(summary.cert?.autoRenewSignal).toBe(EXPIRED_RENEWAL_HINT);
  });

  it('keeps summary daysUntilExpiry consistent with the expired finding day count on fractional days', () => {
    const notAfter = utc('2015-04-12T23:59:59');
    const shortLived = certFacts({ notBefore: utc('2015-04-09T00:00:00'), notAfter });
    // 4255.8 days after notAfter: Math.floor(-4255.8) used to be -4256 while the finding said 4255.
    const now = new Date(notAfter.getTime() + 4255.8 * DAY);
    const { findings, summary } = analyzeTlsProbe(probeResult({ cert: shortLived }), now);
    const expired = findings.find((f) => f.ruleId === 'tls.cert_expired')!;
    expect(summary.cert?.daysUntilExpiry).toBe(-4255);
    expect(expired.description).toContain('4255 days ago');

    // Recently expired (< 1 day ago) still stays negative (< 0) in summary.
    const recent = analyzeTlsProbe(
      probeResult({ cert: shortLived }),
      new Date(notAfter.getTime() + 0.25 * DAY),
    );
    expect(recent.summary.cert?.daysUntilExpiry).toBe(-1);
  });
});

describe('TLS rule: auto-renew signal', () => {
  it('recognises ACME issuers', () => {
    expect(autoRenewSignal(certFacts(), 90)).toContain("Let's Encrypt");
    expect(autoRenewSignal(certFacts({ issuerOrg: 'Google Trust Services' }), 90)).toContain(
      'Google Trust Services',
    );
  });

  it('treats short lifetimes as an automation signal', () => {
    expect(
      autoRenewSignal(certFacts({ issuerOrg: 'Some CA', issuer: 'X (Some CA)' }), 64),
    ).toContain('Short-lived');
  });

  it('returns nothing for long-lived certs from other CAs', () => {
    expect(
      autoRenewSignal(certFacts({ issuerOrg: 'DigiCert Inc', issuer: 'X (DigiCert Inc)' }), 199),
    ).toBeUndefined();
  });

  it('says renewal is not working once the certificate has expired (ACME issuer or short-lived)', () => {
    const expired = certFacts({
      notBefore: utc('2026-01-01T00:00:00'),
      notAfter: utc('2026-01-05T00:00:00'),
    });
    const now = utc('2026-12-05T00:00:00');
    expect(autoRenewSignal(expired, 4, now)).toBe(EXPIRED_RENEWAL_HINT);
    expect(
      autoRenewSignal({ ...expired, issuerOrg: 'Some CA', issuer: 'X (Some CA)' }, 4, now),
    ).toBe(EXPIRED_RENEWAL_HINT);
    // still valid: unchanged hint
    expect(autoRenewSignal(expired, 4, utc('2026-01-02T00:00:00'))).toContain("Let's Encrypt");
  });
});

describe('TLS rule: certificate key vs NIST IR 8547 / NSA Dec 2026 advisory', () => {
  const rsa = (bits: number) => certFacts({ keyType: 'RSA', keyBits: bits, curve: undefined });
  const ec = (curve: string, bits?: number) => certFacts({ keyType: 'EC', curve, keyBits: bits });

  it('RSA 1024 is weak today (high)', () => {
    const f = certKeyFinding(rsa(1024), LOC)!;
    expect(f.severity).toBe('high');
    expect(f.title).toContain('RSA 1024-bit');
  });

  it('RSA 2048 is a low quantum-readiness warning citing NIST IR 8547 and the NSA advisory', () => {
    const f = certKeyFinding(rsa(2048), LOC)!;
    expect(f.severity).toBe('low');
    expect(f.category).toBe('tls');
    expect(f.title).toBe('Certificate key below NSA quantum-readiness guidance (RSA 2048-bit)');
    expectQuantumCitations(f.remediation);
    expect(f.remediation).toMatch(/RSA 3072\+ or ECDSA P-384/);
  });

  it('RSA 3072 boundary: not weak, only the NIST IR 8547 info note', () => {
    const f = certKeyFinding(rsa(3072), LOC)!;
    expect(f.severity).toBe('info');
    expect(f.title).toContain('quantum-vulnerable long term');
    expect(f.description).toContain('NIST IR 8547');
    expect(certKeyFinding(rsa(3071), LOC)!.severity).toBe('low');
    expect(certKeyFinding(rsa(4096), LOC)!.severity).toBe('info');
  });

  it('RSA-PSS follows the same size rules', () => {
    expect(certKeyFinding(certFacts({ keyType: 'RSA-PSS', keyBits: 2048 }), LOC)!.severity).toBe(
      'low',
    );
  });

  it('P-256 is a warning (low), not critical', () => {
    const f = certKeyFinding(ec('P-256', 256), LOC)!;
    expect(f.severity).toBe('low');
    expect(f.title).toContain('ECDSA P-256');
    expect(f.description).toMatch(/P-384 or P-521/);
    expectQuantumCitations(f.remediation);
  });

  it.each(['P-384', 'P-521'])('%s only gets the NIST IR 8547 info note', (curve) => {
    const f = certKeyFinding(ec(curve), LOC)!;
    expect(f.severity).toBe('info');
    expect(f.description).toContain('NIST IR 8547');
    expect(f.description).toContain('2030');
    expect(f.description).toContain('2035');
  });

  it('other curves (secp256k1, brainpool) are flagged like P-256', () => {
    expect(certKeyFinding(ec('secp256k1'), LOC)!.severity).toBe('low');
    expect(certKeyFinding(ec('brainpoolP384r1'), LOC)!.severity).toBe('low');
  });

  it.each(['Ed25519', 'Ed448'])('%s (EdDSA) is a low warning', (keyType) => {
    const f = certKeyFinding(certFacts({ keyType, curve: undefined, keyBits: undefined }), LOC)!;
    expect(f.severity).toBe('low');
    expect(f.title).toContain(`${keyType} (EdDSA)`);
    expect(f.description).toMatch(/EdDSA is not an approved algorithm under CNSA/);
    expectQuantumCitations(f.remediation);
  });

  it('DSA is flagged medium', () => {
    const f = certKeyFinding(certFacts({ keyType: 'DSA', keyBits: 2048, curve: undefined }), LOC)!;
    expect(f.severity).toBe('medium');
    expect(f.description).toContain('CNSA');
  });

  it('post-quantum (ML-DSA) keys produce no key finding', () => {
    expect(
      certKeyFinding(
        certFacts({ keyType: 'ML-DSA-65', curve: undefined, keyBits: undefined }),
        LOC,
      ),
    ).toBeNull();
  });

  it('never uses critical for key strength', () => {
    const all = [
      rsa(1024),
      rsa(2048),
      rsa(4096),
      ec('P-256'),
      ec('P-384'),
      certFacts({ keyType: 'Ed25519' }),
    ].map((c) => certKeyFinding(c, LOC)!.severity);
    expect(all).not.toContain('critical');
  });
});

describe('TLS rule: protocol version', () => {
  it.each([
    ['TLSv1', 'TLS 1.0'],
    ['TLSv1.1', 'TLS 1.1'],
  ])('%s is high', (protocol, label) => {
    const f = tlsVersionFinding(protocol, LOC)!;
    expect(f.severity).toBe('high');
    expect(f.title).toContain(label);
  });

  it('TLS 1.2 is a low quantum-readiness warning citing the NSA advisory', () => {
    const f = tlsVersionFinding('TLSv1.2', LOC)!;
    expect(f.severity).toBe('low');
    expect(f.title).toBe('TLS 1.3 not supported (TLS 1.2 negotiated)');
    expect(f.description).toContain('Dec 2, 2026');
    expectQuantumCitations(f.remediation);
  });

  it('TLS 1.3 produces no finding', () => {
    expect(tlsVersionFinding('TLSv1.3', LOC)).toBeNull();
    expect(tlsVersionFinding(null, LOC)).toBeNull();
  });
});

describe('TLS rule: hybrid post-quantum key exchange', () => {
  it('detects X25519MLKEM768 (0x11EC) as PQ', () => {
    expect(pqHybridStatus(probeResult({ negotiatedGroupId: 0x11ec }))).toBe(true);
  });

  it('classical groups are not PQ', () => {
    expect(pqHybridStatus(probeResult({ negotiatedGroupId: 0x001d }))).toBe(false);
    expect(
      pqHybridStatus(probeResult({ negotiatedGroupId: undefined, negotiatedGroupName: 'X25519' })),
    ).toBe(false);
  });

  it('falls back to the group name when the ServerHello was not parsed', () => {
    expect(
      pqHybridStatus(
        probeResult({ negotiatedGroupId: undefined, negotiatedGroupName: 'X25519MLKEM768' }),
      ),
    ).toBe(true);
  });

  it('TLS 1.2 can never be hybrid PQ', () => {
    expect(pqHybridStatus(probeResult({ protocol: 'TLSv1.2', negotiatedGroupId: undefined }))).toBe(
      false,
    );
  });

  it('is unknown when the runtime could not offer ML-KEM, even if a group was seen', () => {
    expect(pqHybridStatus(probeResult({ pqOffered: false, negotiatedGroupId: 0x001d }))).toBe(
      'unknown',
    );
  });

  it('is unknown when TLS 1.3 was negotiated but the group could not be read', () => {
    expect(pqHybridStatus(probeResult({ negotiatedGroupId: undefined }))).toBe('unknown');
  });

  it('PQ yes → no finding', () => {
    const p = probeResult();
    expect(pqFinding(p, pqHybridStatus(p), LOC)).toBeNull();
  });

  it('PQ no → explicit low warning with remediation and citations', () => {
    const p = probeResult({ negotiatedGroupId: 0x001d });
    const f = pqFinding(p, false, LOC)!;
    expect(f.severity).toBe('low');
    expect(f.title).toBe('No hybrid post-quantum key exchange (X25519MLKEM768)');
    expect(f.description).toContain('X25519');
    expect(f.description).toContain('0x11EC');
    expect(f.remediation).toContain('OpenSSL 3.5+');
    expect(f.remediation).toContain('Cloudflare');
    expectQuantumCitations(f.remediation);
  });

  it('PQ no on TLS 1.2 explains that TLS 1.3 is required', () => {
    const p = probeResult({
      protocol: 'TLSv1.2',
      negotiatedGroupId: undefined,
      negotiatedGroupName: 'prime256v1',
    });
    const f = pqFinding(p, false, LOC)!;
    expect(f.description).toContain('requires TLS 1.3');
    expect(f.description).toContain('P-256');
  });

  it('PQ unknown → info, explicitly not a negative result', () => {
    const f = pqFinding(probeResult({ pqOffered: false }), 'unknown', LOC)!;
    expect(f.severity).toBe('info');
    expect(f.description).toContain('not a negative result');
    expect(f.description).toContain('OpenSSL 3.5');
  });
});

describe('TLS rule: analyzeTlsProbe summary', () => {
  const now = utc('2026-12-04T00:00:00');

  it('best case: TLS 1.3 + PQ + P-384 leaves only the long-term NIST note', () => {
    const { findings, summary } = analyzeTlsProbe(probeResult(), now);
    expect(findings.map((f) => f.severity)).toEqual(['info']);
    expect(findings[0].title).toContain('quantum-vulnerable long term');
    expect(summary).toMatchObject({
      host: 'example.com',
      port: 443,
      version: 'TLSv1.3',
      pqHybrid: true,
      keyExchangeGroup: 'X25519MLKEM768',
      cert: {
        keyType: 'EC',
        curve: 'P-384',
        signatureAlgorithm: 'ecdsa-with-SHA384',
        notBefore: '2026-11-01T00:00:00.000Z',
        lifetimeDays: 90,
        maxLifetimeDays: 200,
        daysUntilExpiry: 56,
      },
    });
    expect(summary.cert?.autoRenewSignal).toContain("Let's Encrypt");
  });

  it('typical legacy origin: TLS 1.2, RSA 2048, no PQ', () => {
    const { findings, summary } = analyzeTlsProbe(
      probeResult({
        protocol: 'TLSv1.2',
        negotiatedGroupId: undefined,
        negotiatedGroupName: 'X25519',
        cert: certFacts({ keyType: 'RSA', keyBits: 2048, curve: undefined }),
      }),
      now,
    );
    expect(summary.pqHybrid).toBe(false);
    expect(summary.keyExchangeGroup).toBe('X25519');
    expect(findings.map((f) => [f.severity, f.title])).toEqual([
      ['low', 'TLS 1.3 not supported (TLS 1.2 negotiated)'],
      ['low', 'No hybrid post-quantum key exchange (X25519MLKEM768)'],
      ['low', 'Certificate key below NSA quantum-readiness guidance (RSA 2048-bit)'],
    ]);
    expect(findings.every((f: ScanFinding) => f.category === 'tls' && f.location === LOC)).toBe(
      true,
    );
  });

  it('handles a probe without a certificate', () => {
    const { summary } = analyzeTlsProbe(probeResult({ cert: null }), now);
    expect(summary.cert).toBeUndefined();
  });

  it('passes the handshake verification error through as trustError (only when not authorized)', () => {
    expect(analyzeTlsProbe(probeResult({ authorized: true }), now).trustError).toBeUndefined();
    expect(analyzeTlsProbe(probeResult(), now).trustError).toBeUndefined();
    expect(
      analyzeTlsProbe(
        probeResult({ authorized: false, authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID' }),
        now,
      ).trustError,
    ).toBe('ERR_TLS_CERT_ALTNAME_INVALID');
    expect(analyzeTlsProbe(probeResult({ authorized: false }), now).trustError).toBe(
      'UNKNOWN_VERIFY_ERROR',
    );
  });

  it('tlsProbeFailure yields a single info finding and an error summary', () => {
    const { findings, summary } = tlsProbeFailure(
      new URL('https://example.com:8443/x'),
      new Error('ECONNREFUSED'),
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: 'info',
      category: 'tls',
      title: 'TLS check could not complete',
    });
    expect(findings[0].evidence).toContain('ECONNREFUSED');
    expect(summary).toEqual({
      host: 'example.com',
      port: 8443,
      version: null,
      pqHybrid: 'unknown',
      error: 'ECONNREFUSED',
    });
  });
});

describe('ServerHello parser', () => {
  it('reads key_share 0x11EC and TLS 1.3 from a ServerHello followed by encrypted records', () => {
    const wire = Buffer.concat([
      record(22, serverHelloMessage({ group: 0x11ec, version: 0x0304 })),
      CCS,
      ENCRYPTED,
    ]);
    expect(parseServerHello(wire)).toEqual({
      cipherSuite: 0x1301,
      keyShareGroup: 0x11ec,
      selectedVersion: 0x0304,
      helloRetryRequest: false,
    });
  });

  it('reads a classical X25519 key share', () => {
    const wire = record(22, serverHelloMessage({ group: 0x001d, version: 0x0304 }));
    expect(parseServerHello(wire)?.keyShareGroup).toBe(0x001d);
  });

  it('skips a HelloRetryRequest and returns the real ServerHello', () => {
    const wire = Buffer.concat([
      record(22, serverHelloMessage({ group: 0x001d, version: 0x0304, hrr: true })),
      CCS,
      record(22, serverHelloMessage({ group: 0x001d, version: 0x0304 })),
      ENCRYPTED,
    ]);
    const hello = parseServerHello(wire);
    expect(hello?.helloRetryRequest).toBe(false);
    expect(hello?.keyShareGroup).toBe(0x001d);
  });

  it('returns the HelloRetryRequest when that is all that was captured', () => {
    const hello = parseServerHello(
      record(22, serverHelloMessage({ group: 0x11ec, version: 0x0304, hrr: true })),
    );
    expect(hello).toMatchObject({ helloRetryRequest: true, keyShareGroup: 0x11ec });
  });

  it('reassembles a ServerHello fragmented across records', () => {
    const msg = serverHelloMessage({ group: 0x11ec, version: 0x0304 });
    const wire = Buffer.concat([
      record(22, msg.subarray(0, 20)),
      record(22, msg.subarray(20)),
      ENCRYPTED,
    ]);
    expect(parseServerHello(wire)?.keyShareGroup).toBe(0x11ec);
  });

  it('TLS 1.2 ServerHello has no key_share', () => {
    const plain = parseServerHello(record(22, serverHelloMessage({ extensions: false })));
    expect(plain).toEqual({ cipherSuite: 0x1301, helloRetryRequest: false });
    const withExts = parseServerHello(record(22, serverHelloMessage({})));
    expect(withExts?.keyShareGroup).toBeUndefined();
  });

  it('returns null for alerts, truncated or garbage input', () => {
    expect(parseServerHello(Buffer.alloc(0))).toBeNull();
    expect(parseServerHello(record(21, Buffer.from([2, 40])))).toBeNull();
    expect(parseServerHello(Buffer.from('HTTP/1.1 400 Bad Request\r\n\r\n'))).toBeNull();
    const msg = serverHelloMessage({ group: 0x11ec, version: 0x0304 });
    expect(parseServerHello(record(22, msg).subarray(0, 30))).toBeNull();
  });
});

describe('certificate parsing', () => {
  const nb = utc('2026-11-01T00:00:00');
  const na = new Date(nb.getTime() + 90 * DAY - 1000);

  it.each([
    [
      'ec-p256',
      { keyType: 'EC', curve: 'P-256', keyBits: 256, signatureAlgorithm: 'ecdsa-with-SHA256' },
    ],
    [
      'ec-p384',
      { keyType: 'EC', curve: 'P-384', keyBits: 384, signatureAlgorithm: 'ecdsa-with-SHA384' },
    ],
    ['rsa-2048', { keyType: 'RSA', keyBits: 2048, signatureAlgorithm: 'sha256WithRSAEncryption' }],
    ['ed25519', { keyType: 'Ed25519', signatureAlgorithm: expect.stringMatching(/^ed25519$/i) }],
  ] as const)('%s certificate facts', (kind, expected) => {
    const { der: certDer } = selfSignedCert(kind, nb, na);
    const facts = certFactsFromX509(new X509Certificate(certDer));
    expect(facts).toMatchObject({
      ...expected,
      subject: 'tls-probe.test',
      issuer: 'Test CA R1 (Deploylens Test)',
      issuerOrg: 'Deploylens Test',
    });
    expect(facts.notBefore.toISOString()).toBe(nb.toISOString());
    expect(facts.notAfter.toISOString()).toBe(na.toISOString());
  });

  it('decodes the signature algorithm OID straight from DER', () => {
    const { der: certDer } = selfSignedCert('ec-p384', nb, na);
    expect(certSignatureAlgorithm(certDer)).toBe('ecdsa-with-SHA384');
    expect(certSignatureAlgorithm(Buffer.from([0x30, 0x03, 0x02, 0x01, 0x00]))).toBeUndefined();
    expect(certSignatureAlgorithm(Buffer.alloc(0))).toBeUndefined();
  });

  it('returns the dotted OID for unknown signature algorithms', () => {
    const fake = seq(seq(), seq(oid('1.2.3.4.5')), der(0x03, Buffer.from([0])));
    expect(certSignatureAlgorithm(fake)).toBe('1.2.3.4.5');
  });
});

describe('probeTls against loopback TLS servers (no internet)', () => {
  const servers: net.Server[] = [];
  const sockets: net.Socket[] = [];
  const pq = localRuntimeSupportsMlKem();

  async function listen(server: net.Server): Promise<number> {
    servers.push(server);
    server.on('connection', (socket: net.Socket) => sockets.push(socket));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return (server.address() as AddressInfo).port;
  }

  function tlsServer(kind: TestKey, options: tls.TlsOptions = {}, validity?: [Date, Date]) {
    const now = Date.now();
    const [nb, na] = validity ?? [new Date(now - 10 * DAY), new Date(now + 80 * DAY - 1000)];
    const { cert, key } = selfSignedCert(kind, nb, na);
    const server = tls.createServer({ cert, key, ...options }, (socket) => {
      socket.on('error', () => {});
      socket.end();
    });
    server.on('tlsClientError', () => {});
    return server;
  }

  beforeEach(() => {
    mockedResolve.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);
  });

  afterEach(async () => {
    mockedResolve.mockImplementation(actualSsrf.resolvePublicAddresses);
    for (const socket of sockets.splice(0)) socket.destroy();
    await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
  });

  it('TLS 1.3 server with hybrid PQ enabled', async () => {
    const port = await listen(
      tlsServer('ec-p256', { ecdhCurve: pq ? 'X25519MLKEM768:X25519' : 'X25519' }),
    );
    const result = await probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 });

    expect(mockedResolve).toHaveBeenCalledWith('tls-probe.test');
    expect(result.protocol).toBe('TLSv1.3');
    expect(result.pqOffered).toBe(pq);
    expect(result.cert).toMatchObject({
      keyType: 'EC',
      curve: 'P-256',
      signatureAlgorithm: 'ecdsa-with-SHA256',
    });
    const { summary, findings } = analyzeTlsProbe(result);
    if (pq) {
      expect(result.negotiatedGroupId).toBe(X25519MLKEM768);
      expect(summary.pqHybrid).toBe(true);
      expect(summary.keyExchangeGroup).toBe('X25519MLKEM768');
    } else {
      expect(summary.pqHybrid).toBe('unknown');
    }
    expect(findings.map((f) => f.title)).toContain(
      'Certificate key below NSA quantum-readiness guidance (ECDSA P-256)',
    );
  });

  it('TLS 1.3 server without PQ (forces a HelloRetryRequest to X25519)', async () => {
    const port = await listen(tlsServer('ec-p384', { ecdhCurve: 'X25519' }));
    const result = await probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 });

    expect(result.protocol).toBe('TLSv1.3');
    expect(result.negotiatedGroupId).toBe(0x001d);
    expect(pqHybridStatus(result)).toBe(pq ? false : 'unknown');
  });

  it('TLS 1.2-only server with an RSA 2048 cert', async () => {
    const port = await listen(tlsServer('rsa-2048', { maxVersion: 'TLSv1.2' }));
    const result = await probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 });

    expect(result.protocol).toBe('TLSv1.2');
    expect(result.negotiatedGroupId).toBeUndefined();
    expect(result.cert).toMatchObject({ keyType: 'RSA', keyBits: 2048 });
    const titles = analyzeTlsProbe(result).findings.map((f) => f.title);
    expect(titles).toContain('TLS 1.3 not supported (TLS 1.2 negotiated)');
    expect(titles).toContain('Certificate key below NSA quantum-readiness guidance (RSA 2048-bit)');
  });

  it('detects a legacy TLS 1.0-only server', async () => {
    const port = await listen(
      tlsServer('rsa-2048', {
        minVersion: 'TLSv1',
        maxVersion: 'TLSv1',
        ciphers: 'DEFAULT:@SECLEVEL=0',
      }),
    );
    const result = await probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 });

    expect(result.protocol).toBe('TLSv1');
    const { findings, summary } = analyzeTlsProbe(result);
    expect(findings[0]).toMatchObject({
      severity: 'high',
      title: 'Outdated TLS version negotiated (TLS 1.0)',
    });
    expect(summary.pqHybrid).toBe(pq ? false : 'unknown');
  });

  it('reads expired certificates instead of rejecting them', async () => {
    const now = Date.now();
    const port = await listen(
      tlsServer('ed25519', {}, [new Date(now - 100 * DAY), new Date(now - 10 * DAY)]),
    );
    const result = await probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 });

    expect(result.cert?.keyType).toBe('Ed25519');
    const severities = analyzeTlsProbe(result).findings.map((f) => f.severity);
    expect(severities).toContain('critical');
  });

  it('records that an untrusted certificate is not trusted, without aborting the handshake', async () => {
    const port = await listen(tlsServer('ec-p384'));
    const result = await probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 });

    // The fixture's issuer ("Test CA R1") differs from its subject, so OpenSSL reports an unknown
    // issuer rather than DEPTH_ZERO_SELF_SIGNED_CERT. Either way it is an untrusted chain.
    expect(result.cert).not.toBeNull();
    expect(result.authorized).toBe(false);
    expect(result.authorizationError).toBe('UNABLE_TO_VERIFY_LEAF_SIGNATURE');
    expect(analyzeTlsProbe(result).trustError).toBe('UNABLE_TO_VERIFY_LEAF_SIGNATURE');
  });

  it('completes the handshake for an IP target (no SNI) and still records verification', async () => {
    const port = await listen(tlsServer('ec-p384'));
    const result = await probeTls(new URL(`https://93.184.216.34:${port}/`), { timeoutMs: 5000 });
    expect(result.authorized).toBe(false);
    expect(result.authorizationError).toBeTruthy();
    expect(result.protocol).toMatch(/^TLSv1\.[23]$/);
  });

  it('rejects when the server does not speak TLS', async () => {
    const port = await listen(
      net.createServer((socket) => {
        socket.on('error', () => {});
        socket.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      }),
    );
    await expect(
      probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 5000 }),
    ).rejects.toThrow();
  });

  it('times out on a server that never answers', async () => {
    const port = await listen(net.createServer((socket) => socket.on('error', () => {})));
    await expect(
      probeTls(new URL(`https://tls-probe.test:${port}/`), { timeoutMs: 200 }),
    ).rejects.toThrow(/timed out/);
  });
});

describe('probeTls SSRF protection', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('refuses hosts that resolve to private addresses before connecting', async () => {
    vi.spyOn(dns, 'lookup').mockImplementation((async () => [
      { address: '10.0.0.5', family: 4 },
    ]) as never);
    const connectSpy = vi.spyOn(net, 'connect');
    await expect(
      probeTls(new URL('https://internal.example/'), { timeoutMs: 1000 }),
    ).rejects.toThrow(SsrfBlockedError);
    expect(connectSpy).not.toHaveBeenCalled();
  });

  it('refuses literal private IPs', async () => {
    await expect(probeTls(new URL('https://127.0.0.1/'), { timeoutMs: 1000 })).rejects.toThrow(
      SsrfBlockedError,
    );
  });
});

describe('runExposureScan TLS integration (mocked probe)', () => {
  const html = '<html><head><title>ok</title></head><body>hello</body></html>';
  const secureHeaders = {
    'content-type': 'text/html',
    'content-security-policy': "default-src 'self'",
    'strict-transport-security': 'max-age=31536000',
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  };

  beforeEach(() => {
    vi.spyOn(dns, 'lookup').mockImplementation((async () => [
      { address: '93.184.216.34', family: 4 },
    ]) as never);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL | Request) => {
        const url =
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'http://redirect.example/') {
          return new Response(null, {
            status: 301,
            headers: { location: 'https://secure.example/' },
          });
        }
        if (new URL(url).pathname === '/')
          return new Response(html, { status: 200, headers: secureHeaders });
        return new Response('not found', { status: 404 });
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  const legacyProbe = vi.fn(async (target: URL): Promise<TlsProbeResult> =>
    probeResult({
      host: target.hostname,
      protocol: 'TLSv1.2',
      negotiatedGroupId: undefined,
      negotiatedGroupName: 'X25519',
      cert: certFacts({
        keyType: 'RSA',
        keyBits: 2048,
        curve: undefined,
        notBefore: new Date(Date.now() - 30 * DAY),
        notAfter: new Date(Date.now() + 60 * DAY - 1000),
      }),
    }),
  );

  it.each(['quick', 'deep'] as const)(
    '%s scan includes TLS findings, summary and score',
    async (mode) => {
      legacyProbe.mockClear();
      const report = await runExposureScan('https://tls-int.example/', {
        mode,
        tlsProbe: legacyProbe,
      });

      expect(legacyProbe).toHaveBeenCalledTimes(1);
      expect(legacyProbe.mock.calls[0][0].toString()).toBe('https://tls-int.example/');
      const tlsFindings = report.findings.filter((f) => f.category === 'tls');
      expect(tlsFindings.map((f) => f.severity)).toEqual(['low', 'low', 'low']);
      expect(report.summary.low).toBeGreaterThanOrEqual(3);
      expect(report.summary.score).toBe(100 - 3 * 3);
      expect(report.tls).toMatchObject({
        host: 'tls-int.example',
        version: 'TLSv1.2',
        pqHybrid: false,
        cert: { keyType: 'RSA', keyBits: 2048, lifetimeDays: 90 },
      });
    },
  );

  it('a failing probe adds an info finding but the scan still succeeds', async () => {
    const failing = vi.fn(async () => {
      throw new Error('connect ETIMEDOUT');
    });
    const report = await runExposureScan('https://tls-fail.example/', {
      mode: 'quick',
      tlsProbe: failing,
    });

    expect(report.findings).toEqual([
      expect.objectContaining({
        severity: 'info',
        category: 'tls',
        title: 'TLS check could not complete',
      }),
    ]);
    expect(report.summary.score).toBe(99);
    expect(report.tls).toMatchObject({
      version: null,
      pqHybrid: 'unknown',
      error: 'connect ETIMEDOUT',
    });
  });

  it('plain http targets skip the TLS probe', async () => {
    const probe = vi.fn(legacyProbe);
    const report = await runExposureScan('http://plain.example/', {
      mode: 'quick',
      tlsProbe: probe,
    });

    expect(probe).not.toHaveBeenCalled();
    expect(report.tls).toBeUndefined();
    expect(report.findings.some((f) => f.title === 'Site not served over HTTPS')).toBe(true);
  });

  it('http targets that redirect to https probe the https host', async () => {
    const probe = vi.fn(async (target: URL) => probeResult({ host: target.hostname }));
    const report = await runExposureScan('http://redirect.example/', {
      mode: 'quick',
      tlsProbe: probe,
    });

    expect(probe).toHaveBeenCalledTimes(1);
    expect(probe.mock.calls[0][0].toString()).toBe('https://secure.example/');
    expect(report.tls?.host).toBe('secure.example');
    expect(report.tls?.pqHybrid).toBe(true);
  });
});

// Real internet handshake; skipped unless SCANNER_LIVE_TESTS=1.
describe.skipIf(!process.env.SCANNER_LIVE_TESTS)('probeTls live (SCANNER_LIVE_TESTS=1)', () => {
  it('cloudflare.com negotiates TLS 1.3 with hybrid PQ', async () => {
    mockedResolve.mockImplementation(actualSsrf.resolvePublicAddresses);
    const result = await probeTls(new URL('https://cloudflare.com/'), { timeoutMs: 10_000 });
    const { summary } = analyzeTlsProbe(result);
    expect(summary.version).toBe('TLSv1.3');
    expect(summary.pqHybrid).toBe(localRuntimeSupportsMlKem() ? true : 'unknown');
    expect(summary.cert?.daysUntilExpiry).toBeGreaterThan(0);
  });
});
