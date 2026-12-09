import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { generateKeyPairSync, sign, X509Certificate, type KeyObject } from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { AddressInfo } from 'node:net';
import type {
  TlsCertFacts,
  TlsChainCertFacts,
  TlsChainFacts,
  TlsProbeResult,
} from '../lib/scanner/types';
import {
  analyzeTlsProbe,
  chromeP256CaFinding,
  chromeP256DistrustStatus,
  chromeP256Wording,
  CHROME_P256_CA_RULE_ID,
  CHROME_P256_CA_NEXT_RENEWAL_RULE_ID,
  CHROME_P256_CA_UNCHECKED_RULE_ID,
  CHROME_P256_DISTRUST_DATE,
  CHROME_P256_SOURCE_URL,
  leafOutlivesChromeP256Cutoff,
  X25519MLKEM768,
} from '../lib/scanner/rules/tls';
import {
  bundledRootCertificates,
  caChainFromServed,
  probeTls,
  servedCertificates,
} from '../lib/scanner/tlsProbe';
import { resolvePublicAddresses } from '../lib/scanner/ssrf';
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
const BEFORE = new Date('2026-12-05T00:00:00Z');
const AFTER = new Date('2027-03-15T00:00:00Z');
const BOTH = { serverKeyP256: true, noPqHybrid: true };

// ---------------------------------------------------------------------------
// Minimal X.509 issuer: throwaway CA hierarchies minted in memory (no key material committed).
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
const ATTR = { O: '2.5.4.10', OU: '2.5.4.11', CN: '2.5.4.3' } as const;
function dn(attrs: Partial<Record<keyof typeof ATTR, string>>): Buffer {
  const rdns = (Object.keys(ATTR) as Array<keyof typeof ATTR>)
    .filter((k) => attrs[k] !== undefined)
    .map((k) => der(0x31, seq(oid(ATTR[k]), der(0x0c, Buffer.from(attrs[k]!)))));
  return seq(...rdns);
}
const utcTime = (d: Date) =>
  der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));

type KeyKind = 'ec-p256' | 'ec-p384' | 'ec-p521' | 'rsa-2048' | 'ed25519';
const SIG: Record<KeyKind, { alg: Buffer; hash: string | null }> = {
  'ec-p256': { alg: seq(oid('1.2.840.10045.4.3.2')), hash: 'sha256' },
  'ec-p384': { alg: seq(oid('1.2.840.10045.4.3.3')), hash: 'sha384' },
  'ec-p521': { alg: seq(oid('1.2.840.10045.4.3.4')), hash: 'sha512' },
  'rsa-2048': { alg: seq(oid('1.2.840.113549.1.1.11'), der(0x05)), hash: 'sha256' },
  ed25519: { alg: seq(oid('1.3.101.112')), hash: null },
};

function keyPair(kind: KeyKind): { privateKey: KeyObject; publicKey: KeyObject } {
  switch (kind) {
    case 'ec-p256':
      return generateKeyPairSync('ec', { namedCurve: 'P-256' });
    case 'ec-p384':
      return generateKeyPairSync('ec', { namedCurve: 'P-384' });
    case 'ec-p521':
      return generateKeyPairSync('ec', { namedCurve: 'P-521' });
    case 'rsa-2048':
      return generateKeyPairSync('rsa', { modulusLength: 2048 });
    case 'ed25519':
      return generateKeyPairSync('ed25519');
  }
}

interface Signer {
  name: Buffer;
  kind: KeyKind;
  privateKey: KeyObject;
}
interface TestCert extends Signer {
  x509: X509Certificate;
  pem: string;
  publicKey: KeyObject;
}

// v3 extensions, so OpenSSL's issuer checks (key usage) are exercised like on real chains.
const TRUE = der(0x01, Buffer.from([0xff]));
const extension = (id: string, critical: boolean, value: Buffer) =>
  seq(oid(id), ...(critical ? [TRUE] : []), der(0x04, value));
const PROFILES = {
  // basicConstraints CA:TRUE; keyUsage keyCertSign + cRLSign
  ca: [
    extension('2.5.29.19', true, seq(TRUE)),
    extension('2.5.29.15', true, der(0x03, Buffer.from([0x01, 0x06]))),
  ],
  // basicConstraints CA:FALSE; keyUsage digitalSignature + keyEncipherment (no keyCertSign)
  leaf: [
    extension('2.5.29.19', false, seq()),
    extension('2.5.29.15', true, der(0x03, Buffer.from([0x05, 0xa0]))),
  ],
};
type Profile = keyof typeof PROFILES;

let serial = 1;
/** v3 certificate for `subject`; self-signed unless `issuer` is given. `keys` reuses a key pair (cross-signs). */
function mint(
  kind: KeyKind,
  subject: Partial<Record<keyof typeof ATTR, string>>,
  issuer?: Signer,
  keys = keyPair(kind),
  profile: Profile = 'ca',
): TestCert {
  const name = dn(subject);
  const signer: Signer = issuer ?? { name, kind, privateKey: keys.privateKey };
  const { alg, hash } = SIG[signer.kind];
  const now = Date.now();
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.from([serial++ & 0x7f])),
    alg,
    signer.name,
    seq(
      utcTime(new Date(now - 10 * DAY)),
      utcTime(new Date(Math.max(now + 150 * DAY, CHROME_P256_DISTRUST_DATE.getTime() + 30 * DAY))),
    ),
    name,
    keys.publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, seq(...PROFILES[profile])),
  );
  const signature = sign(hash, tbs, signer.privateKey);
  const certDer = seq(tbs, alg, der(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const b64 = certDer
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n');
  return {
    name,
    kind,
    privateKey: keys.privateKey,
    publicKey: keys.publicKey,
    x509: new X509Certificate(certDer),
    pem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

const ca = (kind: KeyKind, cn: string, issuer?: Signer) =>
  mint(kind, { O: 'Deploylens Test', CN: cn }, issuer);
const leafOf = (issuer: Signer, kind: KeyKind = 'ec-p256') =>
  mint(kind, { CN: 'chain.test' }, issuer, keyPair(kind), 'leaf');
const x = (...certs: TestCert[]) => certs.map((c) => c.x509);

// ---------------------------------------------------------------------------
// Normalized-facts fixtures for the rule
// ---------------------------------------------------------------------------

function leafFacts(overrides: Partial<TlsCertFacts> = {}): TlsCertFacts {
  // Fixed dates so the default leaf is valid at BEFORE (2026-12-05), outlives the
  // Mar 15, 2027 cutoff, and stays under the 200-day CA/B lifetime cap.
  const notBefore = new Date('2026-11-25T00:00:00Z');
  return {
    subject: 'example.com',
    issuer: 'WE1 (Google Trust Services)',
    issuerOrg: 'Google Trust Services',
    keyType: 'EC',
    curve: 'P-384',
    keyBits: 384,
    signatureAlgorithm: 'ecdsa-with-SHA256',
    notBefore,
    notAfter: new Date('2027-03-16T00:00:00Z'),
    ...overrides,
  };
}

function caFacts(
  subject: string,
  curve: string | undefined,
  overrides: Partial<TlsChainCertFacts> = {},
): TlsChainCertFacts {
  const keyType = curve ? 'EC' : 'RSA';
  return {
    subject,
    issuer: 'Parent CA',
    keyType,
    curve,
    keyBits: curve ? Number(curve.slice(2)) : 2048,
    selfSigned: false,
    role: 'intermediate',
    source: 'served',
    ...overrides,
  };
}
const rootFacts = (
  subject: string,
  curve: string | undefined,
  source: 'served' | 'trust-store' = 'trust-store',
) => caFacts(subject, curve, { role: 'root', selfSigned: true, source, issuer: subject });

function probe(
  chain: TlsChainFacts | undefined,
  cert: TlsCertFacts | null = leafFacts(),
): TlsProbeResult {
  return {
    host: 'example.com',
    port: 443,
    protocol: 'TLSv1.3',
    pqOffered: true,
    negotiatedGroupId: X25519MLKEM768,
    cert,
    chain,
  };
}

const chromeFindings = (p: TlsProbeResult, now = BEFORE) =>
  analyzeTlsProbe(p, now).findings.filter((f) => f.ruleId?.startsWith('tls.chrome_p256'));

// ===========================================================================

describe('chromeP256Wording (date-aware)', () => {
  it('uses future tense before March 15, 2027', () => {
    for (const now of [BEFORE, new Date('2027-03-14T23:59:59.999Z')]) {
      const w = chromeP256Wording(now);
      expect(w.inEffect).toBe(false);
      expect(w.title).toBe(
        'Chrome will stop trusting this certificate on March 15, 2027 (chains to a P-256 CA)',
      );
      expect(w.description('WE1')).toBe(
        'Chrome will stop trusting this certificate on March 15, 2027 because it chains to a P-256 CA (WE1). Visitors will see a full-page warning.',
      );
      expect(w.remediation(BOTH)).toContain('(ideally CNSA 1.0 compliant) before then');
    }
  });

  it('uses past tense on and after March 15, 2027', () => {
    for (const now of [AFTER, new Date('2028-01-01T00:00:00Z')]) {
      const w = chromeP256Wording(now);
      expect(w.inEffect).toBe(true);
      expect(w.title).toBe(
        'Chrome stopped trusting this certificate on March 15, 2027 (chains to a P-256 CA)',
      );
      expect(w.description('WE1')).toBe(
        'Chrome stopped trusting this certificate on March 15, 2027 because it chains to a P-256 CA (WE1). Visitors see a full-page warning.',
      );
      expect(w.remediation(BOTH)).toContain('(ideally CNSA 1.0 compliant) now,');
      expect(w.remediation(BOTH)).not.toContain('before then');
    }
  });

  it('remediation names CNSA 1.0, the CA/hosting provider, the server key and X25519MLKEM768', () => {
    expect(chromeP256Wording(BEFORE).remediation(BOTH)).toBe(
      "Get a replacement certificate from a CA that doesn't use a P-256 key (ideally CNSA 1.0 compliant) before then, " +
        'and check with your CA or hosting provider. Also consider moving your server key off P-256 and enabling X25519MLKEM768.',
    );
  });

  it('"Also consider" only names what applies', () => {
    const r = chromeP256Wording(BEFORE).remediation;
    expect(r({ serverKeyP256: true, noPqHybrid: false })).toMatch(
      /Also consider moving your server key off P-256\.$/,
    );
    expect(r({ serverKeyP256: false, noPqHybrid: true })).toMatch(
      /Also consider enabling X25519MLKEM768\.$/,
    );
    expect(r({ serverKeyP256: false, noPqHybrid: false })).toMatch(
      /check with your CA or hosting provider\.$/,
    );
  });
});

describe('Chrome P-256 CA rule (normalized chain facts)', () => {
  it('P-256 intermediate → one high finding naming the CA, its position, curve and the source', () => {
    const p = probe({
      certs: [caFacts('WE1', 'P-256'), rootFacts('GTS Root R4', 'P-384')],
      rootResolved: true,
    });
    const [f, ...rest] = chromeFindings(p);
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      severity: 'high',
      category: 'tls',
      ruleId: CHROME_P256_CA_RULE_ID,
      location: LOC,
      title: 'Chrome will stop trusting this certificate on March 15, 2027 (chains to a P-256 CA)',
      description:
        'Chrome will stop trusting this certificate on March 15, 2027 because it chains to a P-256 CA (WE1). Visitors will see a full-page warning.',
    });
    expect(f.evidence).toContain(
      'WE1 (chain position 1 above the leaf, served intermediate, curve P-256)',
    );
    expect(f.evidence).toContain('2. GTS Root R4 (trust-store root, ECDSA P-384)');
    expect(f.evidence).toContain(CHROME_P256_SOURCE_URL);
    expect(f.evidence).not.toContain('incomplete');
    // P-384 leaf and hybrid PQ already negotiated: nothing else to suggest.
    expect(f.remediation).toMatch(
      /\(ideally CNSA 1\.0 compliant\) before then, and check with your CA or hosting provider\.$/,
    );
  });

  it('past tense after the cutoff', () => {
    const p = probe({
      certs: [caFacts('WE1', 'P-256'), rootFacts('GTS Root R4', 'P-384')],
      rootResolved: true,
    });
    expect(chromeFindings(p, AFTER)[0].title).toBe(
      'Chrome stopped trusting this certificate on March 15, 2027 (chains to a P-256 CA)',
    );
  });

  it.each([
    ['P-384', 'P-384'],
    ['P-521', 'P-521'],
    ['RSA', undefined],
    ['secp256k1 (not P-256)', 'secp256k1'],
    ['brainpoolP256r1 (not P-256)', 'brainpoolP256r1'],
  ])('%s intermediate + P-384 root → no finding, distrust false', (_label, curve) => {
    const chain = {
      certs: [caFacts('Int', curve), rootFacts('Root', 'P-384')],
      rootResolved: true,
    };
    expect(chromeFindings(probe(chain))).toEqual([]);
    expect(analyzeTlsProbe(probe(chain), BEFORE).summary).toMatchObject({
      chainComplete: true,
      chromeP256Distrust: false,
    });
  });

  it('EdDSA CA → no finding', () => {
    const ed = caFacts('Ed CA', undefined, { keyType: 'Ed25519', keyBits: undefined });
    expect(
      chromeFindings(probe({ certs: [ed, rootFacts('Root', 'P-384')], rootResolved: true })),
    ).toEqual([]);
  });

  it('mixed chain: P-384 intermediate + P-256 root (from the trust store) → high, naming the root', () => {
    const p = probe({
      certs: [caFacts('Int P384', 'P-384'), rootFacts('Root P256', 'P-256')],
      rootResolved: true,
    });
    const [f] = chromeFindings(p);
    expect(f.severity).toBe('high');
    expect(f.description).toContain('chains to a P-256 CA (Root P256)');
    expect(f.evidence).toContain(
      'Root P256 (chain position 2 above the leaf, trust-store root, curve P-256)',
    );
  });

  it('several P-256 CA keys are all listed, names de-duplicated', () => {
    const p = probe({
      certs: [
        caFacts('Amazon ECDSA 256 M02', 'P-256'),
        caFacts('Amazon Root CA 3', 'P-256'),
        rootFacts('Amazon Root CA 3', 'P-256'),
      ],
      rootResolved: true,
    });
    const [f] = chromeFindings(p);
    expect(f.description).toContain('(Amazon ECDSA 256 M02, Amazon Root CA 3)');
    expect(f.evidence).toMatch(
      /^P-256 CA keys: Amazon ECDSA 256 M02 \(chain position 1.*; Amazon Root CA 3 \(chain position 2.*; Amazon Root CA 3 \(chain position 3/,
    );
  });

  describe('severity follows whether the leaf outlives March 15, 2027', () => {
    const chain = {
      certs: [caFacts('WE1', 'P-256'), rootFacts('GTS Root R4', 'P-384')],
      rootResolved: true,
    };
    const notBefore = new Date('2026-11-20T00:00:00Z');
    const p256Chain = (cert: TlsCertFacts | null) => probe(chain, cert);

    it('high when the leaf is valid past the cutoff', () => {
      const outlives = leafFacts({
        notBefore: new Date('2027-01-10T00:00:00Z'),
        notAfter: new Date('2027-04-09T23:59:59Z'),
      });
      const [f] = chromeFindings(p256Chain(outlives));
      expect(f).toMatchObject({
        severity: 'high',
        ruleId: CHROME_P256_CA_RULE_ID,
        title:
          'Chrome will stop trusting this certificate on March 15, 2027 (chains to a P-256 CA)',
      });
      expect(f.evidence).toContain('Leaf notAfter 2027-04-09T23:59:59.000Z');
      expect(f.evidence).not.toContain('on the cutoff date');
      expect(analyzeTlsProbe(p256Chain(outlives), BEFORE).summary).toMatchObject({
        chromeP256Distrust: true,
        leafOutlivesCutoff: true,
      });
    });

    it('low renewal note when the leaf expires before the cutoff', () => {
      const shortLived = leafFacts({ notBefore, notAfter: new Date('2027-02-17T23:59:59Z') });
      const [f] = chromeFindings(p256Chain(shortLived));
      expect(f).toMatchObject({
        severity: 'low',
        ruleId: CHROME_P256_CA_NEXT_RENEWAL_RULE_ID,
        title: 'Your next certificate will need a non-P-256 certificate authority',
      });
      expect(f.description).toContain('Chrome stops trusting P-256 CA keys on March 15, 2027');
      expect(f.description).toContain('The current certificate expires 2027-02-17, before then.');
      expect(f.evidence).toContain('Leaf notAfter 2027-02-17T23:59:59.000Z');
      expect(f.remediation).toMatch(
        /When you renew, get a certificate from a CA that doesn't use a P-256 key/,
      );
      expect(analyzeTlsProbe(p256Chain(shortLived), BEFORE).summary).toMatchObject({
        chromeP256Distrust: true,
        leafOutlivesCutoff: false,
      });
      // Same low note even if the scan happens after the cutoff (the cert is already expired).
      expect(chromeFindings(p256Chain(shortLived), AFTER)[0]).toMatchObject({
        severity: 'low',
        ruleId: CHROME_P256_CA_NEXT_RENEWAL_RULE_ID,
      });
    });

    it('low renewal note when the leaf expires exactly at the cutoff', () => {
      const atCutoff = leafFacts({ notBefore, notAfter: new Date('2027-03-15T00:00:00Z') });
      const [f] = chromeFindings(p256Chain(atCutoff));
      expect(f).toMatchObject({
        severity: 'low',
        ruleId: CHROME_P256_CA_NEXT_RENEWAL_RULE_ID,
        title: 'Your next certificate will need a non-P-256 certificate authority',
      });
      expect(f.description).toContain(
        'The current certificate expires 2027-03-15, on the cutoff date.',
      );
      expect(leafOutlivesChromeP256Cutoff(atCutoff.notAfter)).toBe(false);
      expect(analyzeTlsProbe(p256Chain(atCutoff), BEFORE).summary.leafOutlivesCutoff).toBe(false);
    });

    it('high when the leaf expires one millisecond after the cutoff', () => {
      const justAfter = leafFacts({
        notBefore,
        notAfter: new Date(CHROME_P256_DISTRUST_DATE.getTime() + 1),
      });
      const [f] = chromeFindings(p256Chain(justAfter));
      expect(f).toMatchObject({ severity: 'high', ruleId: CHROME_P256_CA_RULE_ID });
      expect(leafOutlivesChromeP256Cutoff(justAfter.notAfter)).toBe(true);
      expect(analyzeTlsProbe(p256Chain(justAfter), BEFORE).summary.leafOutlivesCutoff).toBe(true);
    });

    it('low when a P-256 CA is present but the leaf expiry could not be read', () => {
      const [f] = chromeFindings(p256Chain(null));
      expect(f).toMatchObject({
        severity: 'low',
        ruleId: CHROME_P256_CA_NEXT_RENEWAL_RULE_ID,
        title: 'Your next certificate will need a non-P-256 certificate authority',
      });
      expect(f.description).toContain('The current certificate expiry could not be read.');
      expect(analyzeTlsProbe(p256Chain(null), BEFORE).summary.leafOutlivesCutoff).toBeUndefined();
    });
  });

  it('P-256 CA with the root unresolved is still high, and says the chain is incomplete', () => {
    const [f] = chromeFindings(probe({ certs: [caFacts('WE1', 'P-256')], rootResolved: false }));
    expect(f.severity).toBe('high');
    expect(f.evidence).toContain('Root CA not found, so the chain shown is incomplete.');
  });

  it('root unresolvable and no P-256 seen → info note only; distrust unknown, not a pass', () => {
    const p = probe({
      certs: [caFacts('Int P384', 'P-384', { issuer: 'Mystery Root (Nobody)' })],
      rootResolved: false,
    });
    const [f, ...rest] = chromeFindings(p);
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      severity: 'info',
      ruleId: CHROME_P256_CA_UNCHECKED_RULE_ID,
      title: 'Chrome P-256 CA check incomplete (root CA not found)',
    });
    expect(f.description).toContain(
      'Root CA not in served chain and not found in trust store; could not check it.',
    );
    expect(f.evidence).toContain('Top served CA Int P384 is issued by Mystery Root (Nobody)');
    const { summary } = analyzeTlsProbe(p, BEFORE);
    expect(summary.chainComplete).toBe(false);
    expect(summary.chromeP256Distrust).toBeUndefined();
  });

  it('missing intermediates (leaf only, issuer not a trusted root) → info note about the missing chain', () => {
    const [f] = chromeFindings(probe({ certs: [], rootResolved: false }));
    expect(f.severity).toBe('info');
    expect(f.description).toContain('No intermediate CA certificate was served');
    expect(f.evidence).toContain('the leaf is issued by WE1 (Google Trust Services)');
    expect(f.evidence).toContain('Served CA chain: none');
  });

  it('self-signed leaf (complete, no CA) → no finding', () => {
    const p = probe({ certs: [], rootResolved: true });
    expect(chromeFindings(p)).toEqual([]);
    expect(analyzeTlsProbe(p, BEFORE).summary).toMatchObject({
      chain: [],
      chainComplete: true,
      chromeP256Distrust: false,
    });
  });

  it('chain could not be read → info finding, never a pass or fail', () => {
    const p = probe(undefined);
    const [f] = chromeFindings(p);
    expect(f).toMatchObject({
      severity: 'info',
      title: 'Chrome P-256 CA check could not run',
      ruleId: CHROME_P256_CA_UNCHECKED_RULE_ID,
    });
    expect(f.description).toContain('not a pass or a fail');
    const { summary } = analyzeTlsProbe(p, BEFORE);
    expect(summary.chain).toBeUndefined();
    expect(summary.chainComplete).toBeUndefined();
    expect(summary.chromeP256Distrust).toBeUndefined();
    expect(chromeP256CaFinding(probe(undefined, null), BEFORE, LOC)?.evidence).toContain(
      'without a readable certificate',
    );
  });

  it('distrust status: true / false / unknown', () => {
    expect(chromeP256DistrustStatus(undefined)).toBeUndefined();
    expect(chromeP256DistrustStatus({ certs: [caFacts('A', 'P-256')], rootResolved: false })).toBe(
      true,
    );
    expect(
      chromeP256DistrustStatus({ certs: [caFacts('A', 'P-384')], rootResolved: false }),
    ).toBeUndefined();
    expect(chromeP256DistrustStatus({ certs: [caFacts('A', 'P-384')], rootResolved: true })).toBe(
      false,
    );
  });

  describe('stays separate from the leaf-key P-256 check', () => {
    const leafTitle = 'Certificate key below NSA quantum-readiness guidance (ECDSA P-256)';

    it('P-256 leaf under a P-384 chain → only the existing low leaf warning', () => {
      const { findings } = analyzeTlsProbe(
        probe(
          {
            certs: [caFacts('E7', 'P-384'), rootFacts('ISRG Root X2', 'P-384')],
            rootResolved: true,
          },
          leafFacts({ curve: 'P-256', keyBits: 256 }),
        ),
        BEFORE,
      );
      expect(findings.map((f) => [f.severity, f.title])).toEqual([['low', leafTitle]]);
    });

    it('P-384 leaf under a P-256 CA → Chrome finding only, leaf gets the usual info note', () => {
      const { findings } = analyzeTlsProbe(
        probe({
          certs: [caFacts('WE1', 'P-256'), rootFacts('GTS Root R4', 'P-384')],
          rootResolved: true,
        }),
        BEFORE,
      );
      expect(findings.map((f) => f.severity)).toEqual(['info', 'high']);
      expect(findings.find((f) => f.title === leafTitle)).toBeUndefined();
    });

    it('P-256 leaf under a P-256 CA → two distinct findings with unchanged leaf wording', () => {
      const { findings } = analyzeTlsProbe(
        probe(
          {
            certs: [caFacts('WE1', 'P-256'), rootFacts('GTS Root R4', 'P-384')],
            rootResolved: true,
          },
          leafFacts({ curve: 'P-256', keyBits: 256 }),
        ),
        BEFORE,
      );
      expect(findings.map((f) => [f.severity, f.title])).toEqual([
        ['low', leafTitle],
        [
          'high',
          'Chrome will stop trusting this certificate on March 15, 2027 (chains to a P-256 CA)',
        ],
      ]);
      expect(findings[0].ruleId).toBeUndefined();
    });
  });

  it('summary chain has exactly the documented fields', () => {
    const { summary } = analyzeTlsProbe(
      probe({
        certs: [
          caFacts('WE1', 'P-256', { signatureAlgorithm: 'ecdsa-with-SHA384' }),
          rootFacts('GTS Root R4', 'P-384'),
        ],
        rootResolved: true,
      }),
      BEFORE,
    );
    expect(summary.chain).toEqual([
      {
        subject: 'WE1',
        issuer: 'Parent CA',
        keyType: 'EC',
        keyBits: 256,
        curve: 'P-256',
        role: 'intermediate',
        source: 'served',
      },
      {
        subject: 'GTS Root R4',
        issuer: 'GTS Root R4',
        keyType: 'EC',
        keyBits: 384,
        curve: 'P-384',
        role: 'root',
        source: 'trust-store',
      },
    ]);
    expect(Object.keys(summary.chain![0]).sort()).toEqual([
      'curve',
      'issuer',
      'keyBits',
      'keyType',
      'role',
      'source',
      'subject',
    ]);
    expect(summary).toMatchObject({
      chainComplete: true,
      chromeP256Distrust: true,
      leafOutlivesCutoff: true,
    });
  });
});

describe('caChainFromServed (real certificates, injected trust store)', () => {
  const rootP384 = ca('ec-p384', 'Test Root P384');
  const rootP256 = ca('ec-p256', 'Test Root P256');
  const rootRsa = ca('rsa-2048', 'Test Root RSA');

  const subjects = (chain: TlsChainFacts) =>
    chain.certs.map((c) => [c.subject, c.curve ?? c.keyType, c.role, c.source]);

  it('P-256 intermediate, root from the trust store', () => {
    const int = ca('ec-p256', 'Int P256', rootP384);
    const chain = caChainFromServed(x(leafOf(int), int), [rootRsa.x509, rootP384.x509]);
    expect(chain.rootResolved).toBe(true);
    expect(subjects(chain)).toEqual([
      ['Int P256', 'P-256', 'intermediate', 'served'],
      ['Test Root P384', 'P-384', 'root', 'trust-store'],
    ]);
    expect(chain.certs[0]).toMatchObject({
      keyType: 'EC',
      keyBits: 256,
      signatureAlgorithm: 'ecdsa-with-SHA384',
      issuer: 'Test Root P384 (Deploylens Test)',
      selfSigned: false,
    });
    expect(chain.certs[1].selfSigned).toBe(true);
    expect(chromeP256DistrustStatus(chain)).toBe(true);
  });

  it.each([
    ['ec-p384', 'P-384'],
    ['ec-p521', 'P-521'],
    ['rsa-2048', 'RSA'],
    ['ed25519', 'Ed25519'],
  ] as const)('%s intermediate is read correctly and is not P-256', (kind, label) => {
    const int = ca(kind, 'Int', rootP384);
    const chain = caChainFromServed(x(leafOf(int), int), [rootP384.x509]);
    expect(subjects(chain)[0]).toEqual(['Int', label, 'intermediate', 'served']);
    expect(chromeP256DistrustStatus(chain)).toBe(false);
  });

  it('P-256 root resolved from the trust store under an RSA intermediate', () => {
    const int = ca('rsa-2048', 'Int RSA', rootP256);
    const chain = caChainFromServed(x(leafOf(int), int), [rootP384.x509, rootP256.x509]);
    expect(subjects(chain)).toEqual([
      ['Int RSA', 'RSA', 'intermediate', 'served'],
      ['Test Root P256', 'P-256', 'root', 'trust-store'],
    ]);
    expect(chromeP256DistrustStatus(chain)).toBe(true);
  });

  it('mixed chain served with its root: P-384 intermediate + served P-256 root', () => {
    const int = ca('ec-p384', 'Int P384', rootP256);
    const chain = caChainFromServed(x(leafOf(int), int, rootP256), []);
    expect(chain.rootResolved).toBe(true);
    expect(subjects(chain)).toEqual([
      ['Int P384', 'P-384', 'intermediate', 'served'],
      ['Test Root P256', 'P-256', 'root', 'served'],
    ]);
  });

  it('root unresolvable → rootResolved false, served CAs still reported', () => {
    const int = ca('ec-p384', 'Int P384', rootP384);
    const chain = caChainFromServed(x(leafOf(int), int), [rootRsa.x509]);
    expect(chain.rootResolved).toBe(false);
    expect(subjects(chain)).toEqual([['Int P384', 'P-384', 'intermediate', 'served']]);
    expect(chromeP256DistrustStatus(chain)).toBeUndefined();
  });

  it('missing intermediates (leaf only) → empty chain, root unresolved', () => {
    const int = ca('ec-p256', 'Int P256', rootP384);
    const chain = caChainFromServed(x(leafOf(int)), [rootP384.x509]);
    expect(chain).toEqual({ certs: [], rootResolved: false });
  });

  it('a leaf issued directly by a trusted root resolves that root', () => {
    const chain = caChainFromServed(x(leafOf(rootP256)), [rootP256.x509]);
    expect(subjects(chain)).toEqual([['Test Root P256', 'P-256', 'root', 'trust-store']]);
  });

  it('self-signed leaf → no CA chain, nothing to resolve', () => {
    const self = mint('ec-p256', { CN: 'self.test' });
    expect(caChainFromServed(x(self), [rootP256.x509])).toEqual({ certs: [], rootResolved: true });
  });

  it('self-signed leaf without keyCertSign (typical default/appliance cert) is still self-signed', () => {
    const keys = keyPair('ec-p256');
    const self = mint('ec-p256', { CN: 'ingress.local' }, undefined, keys, 'leaf');
    expect(self.x509.checkIssued(self.x509)).toBe(false); // why the check can't be checkIssued(self)
    expect(caChainFromServed(x(self), [])).toEqual({ certs: [], rootResolved: true });
  });

  it('out-of-order served chain is linked by issuance', () => {
    const int = ca('ec-p384', 'Int P384', rootP384);
    const chain = caChainFromServed(x(leafOf(int), rootP384, int), []);
    expect(subjects(chain)).toEqual([
      ['Int P384', 'P-384', 'intermediate', 'served'],
      ['Test Root P384', 'P-384', 'root', 'served'],
    ]);
  });

  it('an unrelated P-256 cert in the served list is ignored (no false claim)', () => {
    const int = ca('ec-p384', 'Int P384', rootP384);
    const stray = ca('ec-p256', 'Stray P256', rootP256);
    const chain = caChainFromServed(x(leafOf(int), int, stray), [rootP384.x509, rootP256.x509]);
    expect(subjects(chain).map((s) => s[0])).toEqual(['Int P384', 'Test Root P384']);
    expect(chromeP256DistrustStatus(chain)).toBe(false);
  });

  describe('cross-signed roots', () => {
    // "New Root" (RSA) is a trusted root, also cross-signed by "Old Root" (P-256) for older clients.
    const newKeys = keyPair('rsa-2048');
    const newRoot = mint('rsa-2048', { O: 'Deploylens Test', CN: 'New Root' }, undefined, newKeys);
    const oldRoot = ca('ec-p256', 'Old Root P256');
    const crossSigned = mint(
      'rsa-2048',
      { O: 'Deploylens Test', CN: 'New Root' },
      oldRoot,
      newKeys,
    );
    const int = ca('rsa-2048', 'Int RSA', newRoot);
    const served = x(leafOf(int), int, crossSigned);

    it('stops at the trusted root that shares the cross-sign key; the P-256 cross-signer is not claimed', () => {
      const chain = caChainFromServed(served, [oldRoot.x509, newRoot.x509]);
      expect(subjects(chain)).toEqual([
        ['Int RSA', 'RSA', 'intermediate', 'served'],
        ['New Root', 'RSA', 'intermediate', 'served'],
        ['New Root', 'RSA', 'root', 'trust-store'],
      ]);
      expect(chromeP256DistrustStatus(chain)).toBe(false);
    });

    it('when only the P-256 cross-signer is trusted, that root is the one the chain reaches', () => {
      const chain = caChainFromServed(served, [oldRoot.x509]);
      expect(subjects(chain).at(-1)).toEqual(['Old Root P256', 'P-256', 'root', 'trust-store']);
      expect(chromeP256DistrustStatus(chain)).toBe(true);
    });

    it('also serving the old P-256 root does not pull it in when the new root is trusted', () => {
      const withOldRoot = [...served, oldRoot.x509];
      const chain = caChainFromServed(withOldRoot, [oldRoot.x509, newRoot.x509]);
      expect(subjects(chain)).toEqual([
        ['Int RSA', 'RSA', 'intermediate', 'served'],
        ['New Root', 'RSA', 'intermediate', 'served'],
        ['New Root', 'RSA', 'root', 'trust-store'],
      ]);
      expect(chromeP256DistrustStatus(chain)).toBe(false);
      // Without the new root in the store, the served old root really is where the chain ends.
      expect(subjects(caChainFromServed(withOldRoot, [oldRoot.x509])).at(-1)).toEqual([
        'Old Root P256',
        'P-256',
        'root',
        'served',
      ]);
    });
  });

  it('a trust-store root with the right name but a different key is not accepted', () => {
    const impostorSigner = { ...rootP256, privateKey: keyPair('ec-p256').privateKey };
    const int = ca('ec-p384', 'Int P384', impostorSigner);
    const chain = caChainFromServed(x(leafOf(int), int), [rootP256.x509]);
    expect(chain.rootResolved).toBe(false);
  });

  it('names a CA by CN, falling back to O, and adds the OU when CN is just the org (GlobalSign style)', () => {
    const gs = mint('ec-p256', {
      O: 'GlobalSign',
      OU: 'GlobalSign ECC Root CA - R4',
      CN: 'GlobalSign',
    });
    const orgOnly = mint('ec-p384', { O: 'Org Only CA' });
    const leafGs = leafOf(gs);
    expect(caChainFromServed(x(leafGs), [gs.x509]).certs[0].subject).toBe(
      'GlobalSign (GlobalSign ECC Root CA - R4)',
    );
    expect(caChainFromServed(x(leafOf(orgOnly)), [orgOnly.x509]).certs[0].subject).toBe(
      'Org Only CA',
    );
  });

  it('servedCertificates follows issuerCertificate, stopping at repeats and the depth cap', () => {
    const certs = Array.from(
      { length: 12 },
      (_, i) => ({ fingerprint256: `fp${i}` }) as X509Certificate,
    );
    certs.forEach((c, i) => Object.defineProperty(c, 'issuerCertificate', { value: certs[i + 1] }));
    expect(servedCertificates(certs[0])).toHaveLength(9); // leaf + 8 CAs
    const loop = [{ fingerprint256: 'a' }, { fingerprint256: 'b' }] as X509Certificate[];
    Object.defineProperty(loop[0], 'issuerCertificate', { value: loop[1] });
    Object.defineProperty(loop[1], 'issuerCertificate', { value: loop[0] });
    expect(servedCertificates(loop[0])).toHaveLength(2);
  });

  it('defaults to Node’s bundled root store (parsed once) and does not resolve a private root from it', () => {
    expect(bundledRootCertificates()).toBe(bundledRootCertificates());
    expect(bundledRootCertificates().length).toBe(tls.rootCertificates.length);
    const int = ca('ec-p384', 'Int P384', rootP384);
    expect(caChainFromServed(x(leafOf(int), int)).rootResolved).toBe(false);
  });
});

describe('probeTls reads the served CA chain (loopback, no internet)', () => {
  const servers: net.Server[] = [];
  const sockets: net.Socket[] = [];

  async function serve(certs: TestCert[], key: KeyObject): Promise<number> {
    const server = tls.createServer(
      {
        cert: certs.map((c) => c.pem).join(''),
        key: key.export({ type: 'pkcs8', format: 'pem' }) as string,
      },
      (socket) => {
        socket.on('error', () => {});
        socket.end();
      },
    );
    server.on('tlsClientError', () => {});
    server.on('connection', (socket: net.Socket) => sockets.push(socket));
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return (server.address() as AddressInfo).port;
  }

  beforeEach(() => {
    mockedResolve.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);
  });

  afterEach(async () => {
    mockedResolve.mockImplementation(actualSsrf.resolvePublicAddresses);
    for (const socket of sockets.splice(0)) socket.destroy();
    await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
  });

  it('leaf + P-256 intermediate + P-384 root → served chain and a high Chrome finding', async () => {
    const root = ca('ec-p384', 'Loopback Root P384');
    const int = ca('ec-p256', 'Loopback Int P256', root);
    const leaf = leafOf(int, 'ec-p384');
    const port = await serve([leaf, int, root], leaf.privateKey);
    const result = await probeTls(new URL(`https://chain.test:${port}/`), { timeoutMs: 5000 });

    expect(result.chain?.rootResolved).toBe(true);
    expect(result.chain?.certs.map((c) => [c.subject, c.curve, c.role, c.source])).toEqual([
      ['Loopback Int P256', 'P-256', 'intermediate', 'served'],
      ['Loopback Root P384', 'P-384', 'root', 'served'],
    ]);
    const { findings, summary } = analyzeTlsProbe(result, BEFORE);
    expect(findings.find((f) => f.ruleId === CHROME_P256_CA_RULE_ID)?.severity).toBe('high');
    expect(summary).toMatchObject({
      chainComplete: true,
      chromeP256Distrust: true,
      leafOutlivesCutoff: true,
    });
  });

  it('leaf + P-384 intermediate without its (private) root → root unresolved info note', async () => {
    const root = ca('ec-p384', 'Loopback Root P384');
    const int = ca('ec-p384', 'Loopback Int P384', root);
    const leaf = leafOf(int, 'ec-p384');
    const port = await serve([leaf, int], leaf.privateKey);
    const result = await probeTls(new URL(`https://chain.test:${port}/`), { timeoutMs: 5000 });

    expect(result.chain).toMatchObject({
      rootResolved: false,
      certs: [{ subject: 'Loopback Int P384', source: 'served' }],
    });
    const chrome = analyzeTlsProbe(result, BEFORE).findings.filter((f) =>
      f.ruleId?.startsWith('tls.chrome_p256'),
    );
    expect(chrome.map((f) => [f.severity, f.title])).toEqual([
      ['info', 'Chrome P-256 CA check incomplete (root CA not found)'],
    ]);
  });
});

describe('runExposureScan with a P-256 CA chain (mocked probe)', () => {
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

  it('adds the high Chrome finding next to the separate leaf P-256 warning and populates report.tls.chain', async () => {
    const p256Probe = vi.fn(async (target: URL): Promise<TlsProbeResult> => ({
      ...probe(
        {
          certs: [
            caFacts('WE1', 'P-256', { issuer: 'GTS Root R4 (Google Trust Services LLC)' }),
            rootFacts('GTS Root R4', 'P-384'),
          ],
          rootResolved: true,
        },
        leafFacts({ curve: 'P-256', keyBits: 256 }),
      ),
      host: target.hostname,
    }));
    const report = await runExposureScan('https://p256-ca.example/', {
      mode: 'quick',
      tlsProbe: p256Probe,
    });

    const tlsFindings = report.findings.filter((f) => f.category === 'tls');
    expect(tlsFindings.map((f) => [f.severity, f.ruleId])).toEqual([
      ['low', undefined],
      ['high', CHROME_P256_CA_RULE_ID],
    ]);
    expect(tlsFindings[0].title).toBe(
      'Certificate key below NSA quantum-readiness guidance (ECDSA P-256)',
    );
    expect(tlsFindings[1].title).toMatch(
      /^Chrome (will stop|stopped) trusting this certificate on March 15, 2027 \(chains to a P-256 CA\)$/,
    );
    expect(tlsFindings[1].remediation).toMatch(/Also consider moving your server key off P-256\.$/);

    const { summary } = report;
    expect(summary.critical + summary.high + summary.medium + summary.low + summary.info).toBe(
      report.findings.length,
    );
    expect(summary).toMatchObject({ high: 1, low: 1, score: 100 - 15 - 3 });

    expect(report.tls).toMatchObject({
      host: 'p256-ca.example',
      cert: { keyType: 'EC', curve: 'P-256' },
      chain: [
        { subject: 'WE1', keyType: 'EC', curve: 'P-256', role: 'intermediate', source: 'served' },
        {
          subject: 'GTS Root R4',
          keyType: 'EC',
          curve: 'P-384',
          role: 'root',
          source: 'trust-store',
        },
      ],
      chainComplete: true,
      chromeP256Distrust: true,
      leafOutlivesCutoff: true,
    });
  });
});
