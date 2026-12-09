/**
 * Page-fetch TLS/network failures must never turn into an HTTP 500: certificate problems give a
 * partial report (TLS findings + a certificate finding), everything else a clean 4xx/5xx with a
 * stable code and no stack trace. Fixtures are minted in memory; no internet needed.
 */
import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { generateKeyPairSync, sign } from 'node:crypto';
import { callScan, resetQuota } from './helpers/scanRoute';
import {
  classifyCertVerifyError,
  classifyFetchError,
  findingForCertFailure,
  httpErrorForFailure,
  ScanFetchError,
} from '../lib/scanner/fetchErrors';
import { runExposureScan } from '../lib/scanner/engine';
import type { TlsProbeResult } from '../lib/scanner/types';

// Loopback fixtures: let the SSRF guard accept localhost / 127.0.0.1.
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return {
    ...actual,
    validateScanTarget: vi.fn(async (raw: string) => new URL(raw)),
    assertPublicHttpUrl: vi.fn((raw: string) => new URL(raw)),
    resolveAndAssertPublic: vi.fn(async () => {}),
    resolvePublicAddresses: vi.fn(async () => [{ address: '127.0.0.1', family: 4 }]),
  };
});

const fetcher = vi.hoisted(() => ({ safeFetch: vi.fn() }));
vi.mock('../lib/scanner/fetcher', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/fetcher')>();
  return {
    ...actual,
    safeFetch: (...args: unknown[]) => fetcher.safeFetch(...args),
    isAllowedByRobots: async () => true,
  };
});
const realFetcher =
  await vi.importActual<typeof import('../lib/scanner/fetcher')>('../lib/scanner/fetcher');

// ---- minimal DER X.509 builder (self-signed EC P-256) --------------------------------------
function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const der = (tag: number, ...parts: Buffer[]) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
};
const seq = (...p: Buffer[]) => der(0x30, ...p);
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
const dn = (cn: string) => seq(der(0x31, seq(oid('2.5.4.3'), der(0x0c, Buffer.from(cn)))));
const utcTime = (d: Date) =>
  der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const DAY = 86_400_000;

function selfSigned(notBefore: Date, notAfter: Date) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const alg = seq(oid('1.2.840.10045.4.3.2'));
  const tbs = seq(
    der(0x02, Buffer.from([0x01])),
    alg,
    dn('fixture.test'),
    seq(utcTime(notBefore), utcTime(notAfter)),
    dn('fixture.test'),
    publicKey.export({ type: 'spki', format: 'der' }),
  );
  const cert = seq(
    tbs,
    alg,
    der(0x03, Buffer.concat([Buffer.from([0]), sign('sha256', tbs, privateKey)])),
  );
  const b64 = cert
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n');
  return {
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
  };
}

const servers: https.Server[] = [];
async function serve(notBefore: Date, notAfter: Date): Promise<string> {
  const { cert, key } = selfSigned(notBefore, notAfter);
  const server = https.createServer({ cert, key }, (_req, res) => res.end('<html>hello</html>'));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  return `https://localhost:${(server.address() as AddressInfo).port}/`;
}
afterEach(async () => {
  fetcher.safeFetch.mockReset();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});

function fetchError(code: string, message = 'fetch failed') {
  const err = new TypeError(message) as TypeError & { cause?: unknown };
  err.cause = Object.assign(new Error(code), { code });
  return err;
}

const probeOk = (cert: Partial<NonNullable<TlsProbeResult['cert']>> = {}): TlsProbeResult => ({
  host: 'x.test',
  port: 443,
  protocol: 'TLSv1.3',
  pqOffered: true,
  negotiatedGroupId: 0x11ec,
  cert: {
    subject: 'x.test',
    issuer: 'Test CA',
    keyType: 'EC',
    curve: 'P-384',
    keyBits: 384,
    notBefore: new Date(Date.now() - 10 * DAY),
    notAfter: new Date(Date.now() + 60 * DAY),
    ...cert,
  },
});

describe('classifyFetchError', () => {
  it.each([
    ['CERT_HAS_EXPIRED', 'cert_expired'],
    ['CERT_NOT_YET_VALID', 'cert_not_yet_valid'],
    ['DEPTH_ZERO_SELF_SIGNED_CERT', 'cert_self_signed'],
    ['SELF_SIGNED_CERT_IN_CHAIN', 'cert_self_signed'],
    ['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'cert_untrusted'],
    ['ERR_TLS_CERT_ALTNAME_INVALID', 'cert_hostname_mismatch'],
    ['ECONNREFUSED', 'refused'],
    ['ENOTFOUND', 'dns'],
    ['UND_ERR_CONNECT_TIMEOUT', 'timeout'],
    ['ECONNRESET', 'reset'],
    ['ERR_SSL_WRONG_VERSION_NUMBER', 'cert_other'],
  ])('%s -> %s (as undici nests it in error.cause)', (code, kind) => {
    expect(classifyFetchError(fetchError(code)).kind).toBe(kind);
  });

  it('treats abort/timeout errors as timeouts and unknown errors generically', () => {
    expect(classifyFetchError(Object.assign(new Error('x'), { name: 'AbortError' })).kind).toBe(
      'timeout',
    );
    expect(classifyFetchError(new Error('boom')).kind).toBe('unknown');
    expect(classifyFetchError('weird').kind).toBe('unknown');
  });

  it('maps non-certificate failures to safe HTTP codes', () => {
    expect(
      httpErrorForFailure(classifyFetchError(fetchError('UND_ERR_CONNECT_TIMEOUT'))),
    ).toMatchObject({ status: 504, code: 'TARGET_TIMEOUT' });
    expect(httpErrorForFailure(classifyFetchError(fetchError('ECONNREFUSED')))).toMatchObject({
      status: 502,
      code: 'TARGET_UNREACHABLE',
    });
    // Same code and message as a DNS failure caught up front by the SSRF guard.
    expect(httpErrorForFailure(classifyFetchError(fetchError('ENOTFOUND')))).toEqual({
      status: 400,
      code: 'DNS_NOT_FOUND',
      error: "We couldn't find that domain. Check the spelling and try again.",
    });
  });

  it('classifies handshake verification codes as certificate failures (unknown codes -> cert_other)', () => {
    expect(classifyCertVerifyError('CERT_HAS_EXPIRED').kind).toBe('cert_expired');
    expect(classifyCertVerifyError('DEPTH_ZERO_SELF_SIGNED_CERT').kind).toBe('cert_self_signed');
    expect(classifyCertVerifyError('UNABLE_TO_VERIFY_LEAF_SIGNATURE').kind).toBe('cert_untrusted');
    expect(classifyCertVerifyError('ERR_TLS_CERT_ALTNAME_INVALID').kind).toBe(
      'cert_hostname_mismatch',
    );
    expect(classifyCertVerifyError('CERT_REVOKED')).toMatchObject({
      kind: 'cert_other',
      code: 'CERT_REVOKED',
    });
    expect(classifyCertVerifyError('Hostname/IP does not match certificate')).toMatchObject({
      kind: 'cert_other',
    });
  });

  it('produces certificate findings with the right severities', () => {
    const f = (code: string, opts = {}) =>
      findingForCertFailure(classifyFetchError(fetchError(code)), 'x.test:443', opts);
    expect(f('CERT_HAS_EXPIRED')).toMatchObject({ severity: 'critical', category: 'tls' });
    expect(f('CERT_HAS_EXPIRED', { alreadyReportsExpiry: true })).toBeNull();
    expect(f('DEPTH_ZERO_SELF_SIGNED_CERT')).toMatchObject({ severity: 'high' });
    expect(f('ERR_TLS_CERT_ALTNAME_INVALID')?.title).toMatch(/hostname/i);
    expect(f('UNABLE_TO_VERIFY_LEAF_SIGNATURE')?.title).toMatch(/chain/i);
    expect(f('ECONNREFUSED')).toBeNull();
  });
});

describe('runExposureScan with a page that fails TLS validation (mocked fetch)', () => {
  const scan = (probe = async () => probeOk()) =>
    runExposureScan('https://x.test/', { mode: 'quick', tlsProbe: probe });

  it('expired cert: 200-style partial report with a critical finding, TLS summary and skipped checks', async () => {
    fetcher.safeFetch.mockRejectedValue(fetchError('CERT_HAS_EXPIRED'));
    const report = await scan(async () =>
      probeOk({
        notBefore: new Date(Date.now() - 400 * DAY),
        notAfter: new Date(Date.now() - 5 * DAY),
      }),
    );
    expect(report.summary.critical).toBeGreaterThanOrEqual(1);
    expect(report.findings.filter((f) => /expired/i.test(f.title))).toHaveLength(1); // not duplicated
    expect(report.meta.pagesFetched).toBe(0);
    expect(report.meta.partial).toMatchObject({ reason: 'cert_expired' });
    expect(report.meta.partial!.message).toMatch(/expired/);
    expect(report.meta.partial!.skippedChecks).toContain('security headers');
    expect(report.tls?.cert?.daysUntilExpiry).toBeLessThan(0);
    expect(report.summary.score).toBeLessThan(80);
    expect(JSON.stringify(report)).not.toMatch(/stack|node_modules/);
  });

  it('expired cert still gets the critical finding when the TLS probe itself fails', async () => {
    fetcher.safeFetch.mockRejectedValue(fetchError('CERT_HAS_EXPIRED'));
    const report = await scan(async () => {
      throw new Error('handshake failed');
    });
    expect(report.findings.some((f) => f.severity === 'critical' && /expired/i.test(f.title))).toBe(
      true,
    );
  });

  it('self-signed and untrusted-root certs are flagged high', async () => {
    for (const code of ['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN']) {
      fetcher.safeFetch.mockRejectedValue(fetchError(code));
      const report = await scan();
      expect(
        report.findings.some(
          (f) => f.severity === 'high' && /self-signed|untrusted/i.test(f.title),
        ),
      ).toBe(true);
      expect(report.meta.partial?.reason).toBe('cert_self_signed');
    }
  });

  it('hostname mismatch is flagged high', async () => {
    fetcher.safeFetch.mockRejectedValue(fetchError('ERR_TLS_CERT_ALTNAME_INVALID'));
    const report = await scan();
    expect(report.findings.some((f) => f.severity === 'high' && /hostname/i.test(f.title))).toBe(
      true,
    );
    expect(report.meta.partial?.reason).toBe('cert_hostname_mismatch');
  });

  it('non-certificate failures throw a ScanFetchError with a safe status, never a raw error', async () => {
    fetcher.safeFetch.mockRejectedValue(fetchError('UND_ERR_CONNECT_TIMEOUT'));
    await expect(scan()).rejects.toMatchObject({
      name: 'ScanFetchError',
      statusCode: 504,
      code: 'TARGET_TIMEOUT',
    });
    fetcher.safeFetch.mockRejectedValue(fetchError('ECONNREFUSED'));
    await expect(scan()).rejects.toBeInstanceOf(ScanFetchError);
    fetcher.safeFetch.mockRejectedValue(new Error('totally unexpected'));
    await expect(scan()).rejects.toMatchObject({ statusCode: 502, code: 'TARGET_UNREACHABLE' });
  });
});

describe('runExposureScan against real local https servers (undici fetch + real TLS probe)', () => {
  it('self-signed AND expired certificate: partial report with the critical expiry finding (OpenSSL reports expiry first)', async () => {
    fetcher.safeFetch.mockImplementation(realFetcher.safeFetch);
    const url = await serve(new Date(Date.now() - 800 * DAY), new Date(Date.now() - 10 * DAY));
    const report = await runExposureScan(url, { mode: 'quick' });
    expect(report.meta.partial).toBeDefined();
    expect(report.findings.some((f) => f.severity === 'critical' && /expired/i.test(f.title))).toBe(
      true,
    );
    expect(report.tls?.cert?.daysUntilExpiry).toBeLessThan(0);
  });

  it('self-signed, valid certificate: flagged high, no critical', async () => {
    fetcher.safeFetch.mockImplementation(realFetcher.safeFetch);
    const url = await serve(new Date(Date.now() - 5 * DAY), new Date(Date.now() + 60 * DAY));
    const report = await runExposureScan(url, { mode: 'quick' });
    expect(report.meta.partial?.reason).toBe('cert_self_signed');
    expect(report.summary.critical).toBe(0);
    expect(report.summary.high).toBeGreaterThanOrEqual(1);
  });

  it('connection refused: clean ScanFetchError', async () => {
    fetcher.safeFetch.mockImplementation(realFetcher.safeFetch);
    const server = https.createServer();
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as AddressInfo).port;
    await new Promise((r) => server.close(r));
    await expect(
      runExposureScan(`https://localhost:${port}/`, { mode: 'quick' }),
    ).rejects.toMatchObject({
      name: 'ScanFetchError',
      code: 'TARGET_UNREACHABLE',
    });
  });
});

describe('scan route', () => {
  beforeEach(() => resetQuota());

  it('returns 200 with a partial report (no 500, no stack) for an expired certificate', async () => {
    fetcher.safeFetch.mockRejectedValue(fetchError('CERT_HAS_EXPIRED'));
    const res = await callScan({ url: 'https://expired.test' });
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.report.meta.partial.reason).toBe('cert_expired');
    expect(res.text).not.toMatch(/stack|memoryUsage|at \w+ \(/);
  });

  it('maps a timeout to 504 JSON with a code and no stack', async () => {
    fetcher.safeFetch.mockRejectedValue(fetchError('UND_ERR_CONNECT_TIMEOUT'));
    const res = await callScan({ url: 'https://slow.test' });
    expect(res.status).toBe(504);
    expect(res.body).toEqual({
      success: false,
      error: expect.stringMatching(/too long/),
      code: 'TARGET_TIMEOUT',
    });
  });

  it('unexpected engine errors become a generic 500 without internals', async () => {
    fetcher.safeFetch.mockImplementation(() => {
      throw new RangeError('kaboom internal detail');
    });
    const res = await callScan({ url: 'https://x.test' });
    // classified as unknown fetch failure -> 502, still generic
    expect([500, 502]).toContain(res.status);
    expect(res.text).not.toMatch(/kaboom|stack/);
  });

  it('invalid URL -> 400 INVALID_URL, malformed JSON has no stack', async () => {
    const bad = await callScan({ url: 'ftp://x' });
    expect(bad.status).toBe(400);
    expect(bad.body).toEqual({ success: false, error: expect.any(String), code: 'INVALID_URL' });
    const malformed = await callScan('{bad', { raw: true });
    expect(malformed.status).toBe(400);
    expect(malformed.text).not.toMatch(/stack|memoryUsage/);
  });
});
