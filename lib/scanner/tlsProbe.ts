import 'server-only';
import net from 'node:net';
import tls from 'node:tls';
import { Duplex } from 'node:stream';
import { X509Certificate } from 'node:crypto';
import { resolvePublicAddresses } from './ssrf';
import type {
  TlsCertFacts,
  TlsChainCertFacts,
  TlsChainFacts,
  TlsChainSource,
  TlsProbeFn,
  TlsProbeResult,
} from './types';

/** Offer hybrid PQ first, then classical groups so non-PQ servers still complete the handshake. */
const PQ_GROUPS = 'X25519MLKEM768:X25519:P-256:P-384:P-521';
const CLASSICAL_GROUPS = 'X25519:P-256:P-384:P-521';
/** Bytes of the server's first flight to keep for ServerHello parsing. */
const CAPTURE_LIMIT = 64 * 1024;

let mlKemSupported: boolean | undefined;

/** Whether the local OpenSSL can offer X25519MLKEM768 (OpenSSL 3.5+). */
export function localRuntimeSupportsMlKem(): boolean {
  if (mlKemSupported === undefined) {
    try {
      tls.createSecureContext({ ecdhCurve: PQ_GROUPS });
      mlKemSupported = true;
    } catch {
      mlKemSupported = false;
    }
  }
  return mlKemSupported;
}

// ---------------------------------------------------------------------------
// ServerHello parsing (pure)
// ---------------------------------------------------------------------------

/** RFC 8446 §4.1.3: a ServerHello with this random is a HelloRetryRequest. */
const HRR_RANDOM = Buffer.from(
  'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c',
  'hex',
);
const RECORD_HANDSHAKE = 22;
const RECORD_CHANGE_CIPHER_SPEC = 20;
const HANDSHAKE_SERVER_HELLO = 2;
const EXT_SUPPORTED_VERSIONS = 0x002b;
const EXT_KEY_SHARE = 0x0033;

export interface ServerHelloInfo {
  cipherSuite: number;
  /** key_share group (TLS 1.3). For a HelloRetryRequest, the group the server asked for. */
  keyShareGroup?: number;
  /** supported_versions selected_version (0x0304 = TLS 1.3). */
  selectedVersion?: number;
  helloRetryRequest: boolean;
}

function parseServerHelloBody(b: Buffer): ServerHelloInfo | null {
  // legacy_version(2) random(32) legacy_session_id<0..32> cipher_suite(2) compression(1) extensions<0..2^16-1>
  if (b.length < 35) return null;
  let p = 34 + 1 + b[34];
  if (p + 3 > b.length) return null;
  const info: ServerHelloInfo = {
    cipherSuite: b.readUInt16BE(p),
    helloRetryRequest: b.subarray(2, 34).equals(HRR_RANDOM),
  };
  p += 3;
  if (p + 2 > b.length) return info; // no extensions (pre-TLS 1.3 servers)
  const extEnd = Math.min(b.length, p + 2 + b.readUInt16BE(p));
  p += 2;
  while (p + 4 <= extEnd) {
    const type = b.readUInt16BE(p);
    const len = b.readUInt16BE(p + 2);
    p += 4;
    if (p + len > extEnd) break;
    // ServerHello key_share = group(2) + key_exchange; HelloRetryRequest key_share = selected_group(2).
    if (type === EXT_KEY_SHARE && len >= 2) info.keyShareGroup = b.readUInt16BE(p);
    if (type === EXT_SUPPORTED_VERSIONS && len >= 2) info.selectedVersion = b.readUInt16BE(p);
    p += len;
  }
  return info;
}

/**
 * Parse the raw bytes the server sent (TLS records, as on the wire) and return the
 * ServerHello that completed the handshake. Reassembles handshake messages split across
 * records and skips a HelloRetryRequest in favour of the ServerHello that follows it
 * (falling back to the HRR if that is all we have). Returns null when no ServerHello is found.
 */
export function parseServerHello(data: Buffer): ServerHelloInfo | null {
  const handshake: Buffer[] = [];
  let off = 0;
  while (off + 5 <= data.length) {
    const type = data[off];
    const end = off + 5 + data.readUInt16BE(off + 3);
    if (type === RECORD_HANDSHAKE) {
      handshake.push(data.subarray(off + 5, Math.min(end, data.length)));
    } else if (type !== RECORD_CHANGE_CIPHER_SPEC) {
      break; // alert, or encrypted records (TLS 1.3) — no more plaintext handshake
    }
    off = end;
  }

  const hs = Buffer.concat(handshake);
  let retry: ServerHelloInfo | null = null;
  let p = 0;
  while (p + 4 <= hs.length) {
    const msgType = hs[p];
    const end = p + 4 + hs.readUIntBE(p + 1, 3);
    if (end > hs.length) break;
    if (msgType === HANDSHAKE_SERVER_HELLO) {
      const info = parseServerHelloBody(hs.subarray(p + 4, end));
      if (info && !info.helloRetryRequest) return info;
      if (info) retry = info;
    }
    p = end;
  }
  return retry;
}

// ---------------------------------------------------------------------------
// Certificate helpers (pure)
// ---------------------------------------------------------------------------

const SIGNATURE_ALGORITHMS: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};

function readDer(buf: Buffer, offset: number): { tag: number; start: number; end: number } | null {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset];
  let len = buf[offset + 1];
  let p = offset + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || p + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p++];
  }
  if (p + len > buf.length) return null;
  return { tag, start: p, end: p + len };
}

function decodeOid(bytes: Buffer): string {
  const arcs: number[] = [];
  let value = 0;
  for (const byte of bytes) {
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      arcs.push(value);
      value = 0;
    }
  }
  if (!arcs.length) return '';
  const first = arcs[0] < 80 ? [Math.floor(arcs[0] / 40), arcs[0] % 40] : [2, arcs[0] - 80];
  return [...first, ...arcs.slice(1)].join('.');
}

/** Signature algorithm of a DER certificate (Certificate.signatureAlgorithm), e.g. 'ecdsa-with-SHA256'. */
export function certSignatureAlgorithm(der: Buffer): string | undefined {
  const cert = readDer(der, 0);
  if (!cert || cert.tag !== 0x30) return undefined;
  const tbs = readDer(der, cert.start);
  if (!tbs || tbs.tag !== 0x30) return undefined;
  const algId = readDer(der, tbs.end);
  if (!algId || algId.tag !== 0x30) return undefined;
  const oid = readDer(der, algId.start);
  if (!oid || oid.tag !== 0x06) return undefined;
  const dotted = decodeOid(der.subarray(oid.start, oid.end));
  return SIGNATURE_ALGORITHMS[dotted] ?? dotted;
}

const CURVE_NAMES: Record<string, string> = {
  prime256v1: 'P-256',
  secp256r1: 'P-256',
  secp384r1: 'P-384',
  secp521r1: 'P-521',
};
const CURVE_BITS: Record<string, number> = { 'P-256': 256, 'P-384': 384, 'P-521': 521 };

/** Map OpenSSL curve names to NIST names ('prime256v1' → 'P-256'); others pass through. */
export function normalizeCurveName(name: string): string {
  return CURVE_NAMES[name] ?? name;
}

function dnField(dn: string | undefined, key: string): string | undefined {
  for (const line of (dn ?? '').split('\n')) {
    const i = line.indexOf('=');
    if (i > 0 && line.slice(0, i) === key) return line.slice(i + 1);
  }
  return undefined;
}

export function certFactsFromX509(x509: X509Certificate): TlsCertFacts {
  const key = x509.publicKey;
  const details = key.asymmetricKeyDetails ?? {};
  const facts: TlsCertFacts = {
    keyType: key.asymmetricKeyType ?? 'unknown',
    notBefore: new Date(x509.validFrom),
    notAfter: new Date(x509.validTo),
  };

  switch (key.asymmetricKeyType) {
    case 'rsa':
    case 'rsa-pss':
      facts.keyType = key.asymmetricKeyType === 'rsa' ? 'RSA' : 'RSA-PSS';
      facts.keyBits = details.modulusLength;
      break;
    case 'dsa':
      facts.keyType = 'DSA';
      facts.keyBits = details.modulusLength;
      break;
    case 'ec':
      facts.keyType = 'EC';
      if (details.namedCurve) {
        facts.curve = normalizeCurveName(details.namedCurve);
        facts.keyBits = CURVE_BITS[facts.curve];
      }
      break;
    case 'ed25519':
      facts.keyType = 'Ed25519';
      break;
    case 'ed448':
      facts.keyType = 'Ed448';
      break;
    default:
      facts.keyType = (key.asymmetricKeyType ?? 'unknown').toUpperCase();
  }

  // X509Certificate.signatureAlgorithm only exists on newer Node versions.
  facts.signatureAlgorithm = x509.signatureAlgorithm ?? certSignatureAlgorithm(x509.raw);

  const issuerCn = dnField(x509.issuer, 'CN');
  facts.issuerOrg = dnField(x509.issuer, 'O');
  facts.issuer =
    issuerCn && facts.issuerOrg
      ? `${issuerCn} (${facts.issuerOrg})`
      : (issuerCn ?? facts.issuerOrg ?? x509.issuer.replace(/\n/g, ', '));
  facts.subject = dnField(x509.subject, 'CN');
  return facts;
}

// ---------------------------------------------------------------------------
// CA chain (served certificates + local trust store; never fetches anything)
// ---------------------------------------------------------------------------

/** Most CA certificates followed above the leaf. */
export const MAX_CHAIN_DEPTH = 8;

/**
 * The certificates the server sent, leaf first, in the order it sent them. Node exposes the peer
 * chain as-is through `issuerCertificate` (no trust-store certs added, no reordering).
 */
export function servedCertificates(
  leaf: X509Certificate,
  maxDepth = MAX_CHAIN_DEPTH,
): X509Certificate[] {
  const certs: X509Certificate[] = [];
  const seen = new Set<string>();
  for (
    let c: X509Certificate | undefined = leaf;
    c && certs.length <= maxDepth;
    c = c.issuerCertificate
  ) {
    if (seen.has(c.fingerprint256)) break;
    seen.add(c.fingerprint256);
    certs.push(c);
  }
  return certs;
}

/** Signature check that fails closed: an unverifiable link is not a link (the chain then reads as incomplete). */
function signedBy(cert: X509Certificate, key: X509Certificate['publicKey']): boolean {
  try {
    return cert.verify(key);
  } catch {
    return false;
  }
}

/** `child` names `parent` as its issuer (name, key id, key usage) and `parent`'s key signed it. */
const issuedBy = (child: X509Certificate, parent: X509Certificate) =>
  child.checkIssued(parent) && signedBy(child, parent.publicKey);

/**
 * Issuer name equals subject and the cert's own key signed it. Not checkIssued(self): that also
 * requires keyCertSign, which self-signed server certs usually lack.
 */
const isSelfSigned = (cert: X509Certificate) =>
  cert.subject === cert.issuer && signedBy(cert, cert.publicKey);

/** A trusted root with the same subject and key: `cert` is that trust anchor (or a cross-signed copy of it). */
const trustAnchorFor = (cert: X509Certificate, trustStore: readonly X509Certificate[]) =>
  trustStore.find((r) => r.subject === cert.subject && r.publicKey.equals(cert.publicKey));

let bundledRoots: X509Certificate[] | undefined;

/** Node's bundled Mozilla root store (`tls.rootCertificates`), parsed once. */
export function bundledRootCertificates(): X509Certificate[] {
  if (!bundledRoots) {
    bundledRoots = [];
    for (const pem of tls.rootCertificates) {
      try {
        bundledRoots.push(new X509Certificate(pem));
      } catch {
        /* skip a root this runtime can't parse */
      }
    }
  }
  return bundledRoots;
}

/** Subject CN, falling back to O; adds the OU when the CN alone is just the org name (e.g. GlobalSign roots). */
function caName(subject: string): string {
  const o = dnField(subject, 'O');
  const ou = dnField(subject, 'OU');
  const name = dnField(subject, 'CN') ?? o;
  if (ou && (!name || name === o)) return name ? `${name} (${ou})` : ou;
  return name ?? subject.replace(/\n/g, ', ');
}

function chainCertFacts(x509: X509Certificate, source: TlsChainSource): TlsChainCertFacts {
  const { issuer, keyType, keyBits, curve, signatureAlgorithm } = certFactsFromX509(x509);
  const selfSigned = isSelfSigned(x509);
  return {
    subject: caName(x509.subject),
    issuer,
    keyType,
    keyBits,
    curve,
    signatureAlgorithm,
    selfSigned,
    role: source === 'trust-store' || selfSigned ? 'root' : 'intermediate',
    source,
  };
}

/**
 * CA certificates above the leaf, linked by issuance from the leaf upward. Only served certs that
 * actually issued the previous one are used, so out-of-order chains work and unrelated extra certs
 * are ignored. The walk stops at a served self-signed root, or at a served cert that is a trusted
 * root in `trustStore` (same subject and key, e.g. a cross-signed copy): path building ends at that
 * anchor, so whatever cross-signed it is not part of the chain even when the server sends it too.
 * If the served certs run out below a root, the top cert's issuer is looked up in `trustStore`.
 */
export function caChainFromServed(
  served: readonly X509Certificate[],
  trustStore: readonly X509Certificate[] = bundledRootCertificates(),
): TlsChainFacts {
  const [leaf, ...pool] = served;
  if (!leaf) return { certs: [], rootResolved: false };
  if (isSelfSigned(leaf)) return { certs: [], rootResolved: true };

  const certs: TlsChainCertFacts[] = [];
  let top = leaf;
  while (certs.length < MAX_CHAIN_DEPTH) {
    const i = pool.findIndex((c) => issuedBy(top, c));
    if (i < 0) break;
    [top] = pool.splice(i, 1);
    const facts = chainCertFacts(top, 'served');
    certs.push(facts);
    if (facts.selfSigned) return { certs, rootResolved: true };
    const anchor = trustAnchorFor(top, trustStore);
    if (anchor) {
      certs.push(chainCertFacts(anchor, 'trust-store'));
      return { certs, rootResolved: true };
    }
  }

  const root = trustStore.find((r) => issuedBy(top, r));
  if (root) certs.push(chainCertFacts(root, 'trust-store'));
  return { certs, rootResolved: root !== undefined };
}

/** Never throws: a chain that can't be read is reported as undefined (the check then says so). */
function readCaChain(leaf: X509Certificate): TlsChainFacts | undefined {
  try {
    return caChainFromServed(servedCertificates(leaf));
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// Network probe
// ---------------------------------------------------------------------------

/** Node types authorizationError as Error but sets a string code (e.g. 'CERT_HAS_EXPIRED'). */
function authorizationCode(error: unknown): string | undefined {
  if (!error) return undefined;
  if (typeof error === 'string') return error;
  const e = error as { code?: unknown; message?: unknown };
  if (typeof e.code === 'string') return e.code;
  return typeof e.message === 'string' ? e.message : 'UNKNOWN_VERIFY_ERROR';
}

/** Pass-through duplex over a raw socket that keeps a copy of the first bytes the server sends. */
function recordingStream(
  raw: net.Socket,
  limit: number,
): { stream: Duplex; captured: () => Buffer } {
  const chunks: Buffer[] = [];
  let size = 0;
  const stream = new Duplex({
    read() {
      raw.resume();
    },
    write(chunk: Buffer, _encoding, callback) {
      raw.write(chunk, callback);
    },
    final(callback) {
      raw.end(callback);
    },
    destroy(err, callback) {
      raw.destroy();
      callback(err);
    },
  });
  raw.on('data', (data: Buffer) => {
    if (size < limit) {
      const part = data.subarray(0, limit - size);
      chunks.push(part);
      size += part.length;
    }
    if (!stream.push(data)) raw.pause();
  });
  raw.on('end', () => stream.push(null));
  raw.on('close', () => stream.destroy());
  return { stream, captured: () => Buffer.concat(chunks) };
}

/**
 * One TLS handshake against target host:port (default 443). Connects only to an address that
 * passed the SSRF checks (no re-resolution), offers X25519MLKEM768 when the local OpenSSL
 * supports it, accepts TLS 1.0–1.3 so legacy-only servers can be detected, and never aborts on
 * an invalid certificate (we want to inspect it even when it is expired or untrusted). The
 * verification result is still recorded in `authorized` / `authorizationError`.
 */
export const probeTls: TlsProbeFn = async (target, { timeoutMs }) => {
  const host = target.hostname;
  const port = target.port ? Number(target.port) : 443;
  const [{ address }] = await resolvePublicAddresses(host);
  const pqOffered = localRuntimeSupportsMlKem();

  return new Promise<TlsProbeResult>((resolve, reject) => {
    let settled = false;
    let socket: tls.TLSSocket | undefined;
    const raw = net.connect({ host: address, port });

    const finish = (err: Error | null, result?: TlsProbeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      raw.destroy();
      if (err) reject(err);
      else resolve(result as TlsProbeResult);
    };
    const timer = setTimeout(
      () => finish(new Error(`TLS handshake timed out after ${timeoutMs}ms`)),
      timeoutMs,
    );

    raw.on('error', (err) => finish(err));
    raw.once('connect', () => {
      const recorder = recordingStream(raw, CAPTURE_LIMIT);
      socket = tls.connect({
        socket: recorder.stream,
        // `host` is only used for the certificate hostname check (the socket is already connected);
        // without it an IP target would be checked against 'localhost'.
        host,
        servername: net.isIP(host) ? undefined : host,
        ecdhCurve: pqOffered ? PQ_GROUPS : CLASSICAL_GROUPS,
        minVersion: 'TLSv1',
        ciphers: 'DEFAULT:@SECLEVEL=0',
        rejectUnauthorized: false,
      });
      socket.on('error', (err) => finish(err));
      socket.on('close', () =>
        finish(new Error('Connection closed before the TLS handshake completed')),
      );
      socket.once('secureConnect', () => {
        try {
          const s = socket as tls.TLSSocket;
          const keyInfo = s.getEphemeralKeyInfo() as tls.EphemeralKeyInfo | null;
          const hello = parseServerHello(recorder.captured());
          const x509 = s.getPeerX509Certificate();
          finish(null, {
            host,
            port,
            protocol: s.getProtocol(),
            pqOffered,
            negotiatedGroupId: hello?.keyShareGroup,
            negotiatedGroupName: keyInfo?.name,
            cert: x509 ? certFactsFromX509(x509) : null,
            chain: x509 ? readCaChain(x509) : undefined,
            authorized: s.authorized,
            authorizationError: s.authorized ? undefined : authorizationCode(s.authorizationError),
          });
        } catch (err) {
          finish(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });
  });
};
