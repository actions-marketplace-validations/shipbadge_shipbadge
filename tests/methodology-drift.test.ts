/**
 * Every /methodology catalog entry is compared with what the rule code really reports: the set of
 * severities named in the entry must equal the set of severities the rule produces for inputs
 * that exercise each branch. Secret-shaped inputs are generated at runtime.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { CHECK_GROUPS, type CatalogCheck } from '../lib/scanner/checkCatalog';
import type { ScanFinding, TlsCertFacts, TlsProbeResult } from '../lib/scanner/types';
import { SECRET_RULES, scanTextForSecrets } from '../lib/scanner/rules/secrets';
import { PUBLIC_ENV_RULE, scanPublicEnvNames } from '../lib/scanner/rules/publicEnv';
import { SENSITIVE_PATH_PROBES } from '../lib/scanner/rules/paths';
import { SECURITY_HEADERS, analyzeSecurityHeaders } from '../lib/scanner/rules/headers';
import { analyzeCookies } from '../lib/scanner/rules/cookies';
import { analyzeMixedContent } from '../lib/scanner/rules/mixedContent';
import { analyzeSri } from '../lib/scanner/rules/sri';
import { analyzeDnsHygiene, type DnsResolver } from '../lib/scanner/rules/dnsHygiene';
import { evaluateSecurityTxt } from '../lib/scanner/rules/securityTxt';
import {
  detectBackendSignals,
  findingsFromBackendSignals,
  probeSupabaseRls,
} from '../lib/scanner/rules/backends';
import {
  X25519MLKEM768,
  certExpiryFinding,
  certKeyFinding,
  certLifetimeFinding,
  chromeP256CaFinding,
  pqFinding,
  tlsVersionFinding,
} from '../lib/scanner/rules/tls';
import { findingForCertFailure } from '../lib/scanner/fetchErrors';
import { httpsRedirectFinding } from '../lib/scanner/engine';
import { SOURCE_MAP_SEVERITY } from '../lib/scanner/sourceMaps';

const DAY = 86_400_000;
const U = 'https://app.test/';
const SEVERITY_RE = /critical|high|medium|low|info/g;
const tokens = (c: CatalogCheck): Set<string> =>
  new Set(String(c.severity).match(SEVERITY_RE) ?? []);
const sevs = (list: Array<ScanFinding | null | undefined>): Set<string> =>
  new Set(list.filter((f): f is ScanFinding => !!f).map((f) => f.severity));

const rnd = (seed: string, n: number): string => {
  let out = '';
  for (let i = 0; out.length < n; i++) {
    out += createHash('sha256')
      .update(`${seed}:${i}`)
      .digest('base64')
      .replace(/[^A-Za-z0-9]/g, '');
  }
  return out.slice(0, n);
};
const hex32 = (seed: string) => createHash('md5').update(seed).digest('hex');

const err = (code: string) => Object.assign(new Error(code), { code });
const dns = (z: { mx: boolean; spf: boolean; dmarc: 'none' | 'p=none' | 'ok' }): DnsResolver => ({
  resolveTxt: async (n) => {
    if (n.startsWith('_dmarc.')) {
      if (z.dmarc === 'none') throw err('ENOTFOUND');
      return [[z.dmarc === 'ok' ? 'v=DMARC1; p=reject' : 'v=DMARC1; p=none']];
    }
    if (!z.spf) throw err('ENODATA');
    return [['v=spf1 -all']];
  },
  resolveMx: async () => {
    if (!z.mx) throw err('ENODATA');
    return [{ exchange: 'mx.app.test', priority: 1 }];
  },
  resolveCaa: async () => [],
});

function cert(over: Partial<TlsCertFacts> = {}): TlsCertFacts {
  const notBefore = over.notBefore ?? new Date(Date.now() - 10 * DAY);
  return {
    subject: 'app.test',
    issuer: 'Test CA',
    keyType: 'EC',
    curve: 'P-384',
    keyBits: 384,
    notBefore,
    notAfter: new Date(notBefore.getTime() + 90 * DAY),
    ...over,
  };
}
function probe(over: Partial<TlsProbeResult> = {}): TlsProbeResult {
  return {
    host: 'app.test',
    port: 443,
    protocol: 'TLSv1.3',
    pqOffered: true,
    negotiatedGroupId: X25519MLKEM768,
    cert: cert(),
    ...over,
  };
}
const p256Ca = {
  subject: 'P256 CA',
  keyType: 'EC',
  curve: 'P-256',
  keyBits: 256,
  selfSigned: false,
  role: 'intermediate',
  source: 'served',
} as const;

async function observed(id: string): Promise<Set<string>> {
  if (id.startsWith('path.')) {
    return new Set([SENSITIVE_PATH_PROBES.find((p) => `path.${p.path}` === id)!.severity]);
  }
  if (id.startsWith('header.')) {
    const name = id.slice('header.'.length);
    const h = analyzeSecurityHeaders(new Headers(), U, true).filter((f) =>
      f.title.includes(`Missing ${name} `),
    );
    expect(h, id).toHaveLength(1);
    expect(SECURITY_HEADERS.some((x) => x.name === name)).toBe(true);
    return sevs(h);
  }
  switch (id) {
    case 'secret.patterns':
      return new Set(SECRET_RULES.map((r) => r.severity));
    case 'secret.public_client_identifier':
    case 'secret.browser_config_key': {
      const text = [
        'const e={',
        `alchemyApiKey:"${rnd('alchemy', 32)}",`,
        `datadogClientToken:"pub${hex32('dd')}",`,
        `privyClientId:"client-${rnd('privyclient', 44)}",`,
        `statsigApiKey:"client-${rnd('statsig', 43)}",`,
        `tradingApiKey:"${rnd('trading', 40)}",`,
        `walletConnectProjectId:"${hex32('wc')}"};`,
      ].join('');
      return sevs(scanTextForSecrets(text, U).filter((f) => f.ruleId === id));
    }
    case PUBLIC_ENV_RULE.ruleId:
      return sevs(
        scanPublicEnvNames(
          `<script id="__NEXT_DATA__">${JSON.stringify({ NEXT_PUBLIC_API_SECRET: rnd('env', 32), NEXT_PUBLIC_CLIENT_SECRET: 'Clientgeheimnis' })}</script>`,
          U,
        ),
      );
    case 'source_map':
      return new Set([SOURCE_MAP_SEVERITY]);
    case 'backend.supabase': {
      const anon = `eyJ${rnd('h', 20)}.${rnd('p', 30)}.${rnd('s', 30)}`;
      const signals = detectBackendSignals(
        `https://abcdefghij.supabase.co supabaseAnonKey = "${anon}"`,
      );
      const res = (status: number, range?: string) =>
        vi.fn(
          async () =>
            new Response('[]', { status, headers: range ? { 'content-range': range } : {} }),
        );
      const rows = await probeSupabaseRls(
        signals.supabaseUrl!,
        signals.supabaseAnonKey!,
        res(200, '0-0/12') as unknown as typeof fetch,
        500,
      );
      const open = await probeSupabaseRls(
        signals.supabaseUrl!,
        signals.supabaseAnonKey!,
        res(200) as unknown as typeof fetch,
        500,
      );
      return sevs([...findingsFromBackendSignals(signals, U), rows, open]);
    }
    case 'cors.wildcard': {
      const wild = new Headers({ 'access-control-allow-origin': '*' });
      const cred = new Headers({
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
      });
      return sevs(
        [...analyzeSecurityHeaders(wild, U, true), ...analyzeSecurityHeaders(cred, U, true)].filter(
          (f) => f.category === 'cors',
        ),
      );
    }
    case 'cookies.session_flags':
    case 'cookies.flags':
      return sevs(
        analyzeCookies(
          new Headers([
            ['set-cookie', 'session=1'],
            ['set-cookie', 'theme=dark'],
          ]),
          U,
          true,
        ).filter((f) => f.ruleId === id),
      );
    case 'mixed.active':
    case 'mixed.passive':
    case 'mixed.form_action': {
      const page =
        '<script src="http://a.test/x.js"></script><img src="http://a.test/i.png"><form action="http://a.test/"></form>';
      const upgraded = new Headers({ 'content-security-policy': 'upgrade-insecure-requests' });
      return sevs(
        [
          ...analyzeMixedContent(page, U, true),
          ...analyzeMixedContent(page, U, true, upgraded),
        ].filter((f) => f.ruleId === id),
      );
    }
    case 'sri.missing':
      return sevs(analyzeSri('<script src="https://c.other.test/y.js"></script>', U));
    case 'dns.dmarc_missing':
    case 'dns.dmarc_none':
    case 'dns.spf_missing':
    case 'dns.spf_no_mail':
    case 'dns.caa_missing': {
      const all = [
        ...(await analyzeDnsHygiene('app.test', dns({ mx: true, spf: false, dmarc: 'none' }))),
        ...(await analyzeDnsHygiene('app.test', dns({ mx: false, spf: false, dmarc: 'p=none' }))),
      ];
      return sevs(all.filter((f) => f.ruleId === id));
    }
    case 'info.security_txt_present':
      return sevs([evaluateSecurityTxt(200, 'Contact: https://app.test/r', U, 'text/plain')]);
    case 'tls.https':
      return sevs(
        analyzeSecurityHeaders(new Headers(), 'http://app.test/', false).filter(
          (f) => f.category === 'tls',
        ),
      );
    case 'tls.http_redirects_to_https':
      return sevs([httpsRedirectFinding(new URL('http://app.test/'), U)]);
    case 'tls.trust':
      return sevs(
        (
          [
            'cert_expired',
            'cert_not_yet_valid',
            'cert_self_signed',
            'cert_untrusted',
            'cert_hostname_mismatch',
            'cert_other',
          ] as const
        ).map((kind) => findingForCertFailure({ kind } as never, 'app.test:443')),
      );
    case 'tls.version':
      return sevs([
        tlsVersionFinding('TLSv1', 'app.test:443'),
        tlsVersionFinding('TLSv1.2', 'app.test:443'),
      ]);
    case 'tls.pq': {
      const p = probe({ negotiatedGroupId: 0x001d });
      return sevs([
        pqFinding(p, false, 'l'),
        pqFinding(probe({ pqOffered: false }), 'unknown', 'l'),
      ]);
    }
    case 'tls.certificate': {
      const now = new Date();
      const exp = (days: number) =>
        certExpiryFinding(
          cert({
            notBefore: new Date(now.getTime() - (90 - days) * DAY),
            notAfter: new Date(now.getTime() + days * DAY),
          }),
          now,
          'l',
        );
      return sevs([
        certKeyFinding(cert({ keyType: 'RSA', curve: undefined, keyBits: 1024 }), 'l'),
        certKeyFinding(cert({ keyType: 'RSA', curve: undefined, keyBits: 2048 }), 'l'),
        certKeyFinding(cert({ keyType: 'RSA', curve: undefined, keyBits: 4096 }), 'l'),
        certKeyFinding(cert({ keyType: 'DSA', curve: undefined, keyBits: 2048 }), 'l'),
        certLifetimeFinding(
          cert({
            notBefore: new Date('2026-06-01T00:00:00Z'),
            notAfter: new Date('2027-06-01T00:00:00Z'),
          }),
          'l',
        ),
        certExpiryFinding(
          cert({
            notBefore: new Date(now.getTime() - 100 * DAY),
            notAfter: new Date(now.getTime() - DAY),
          }),
          now,
          'l',
        ),
        exp(3),
        exp(20),
        exp(40),
      ]);
    }
    case 'tls.chain': {
      const now = new Date('2026-12-09T00:00:00Z');
      const longLeaf = cert({ notAfter: new Date('2028-01-01T00:00:00Z') });
      const shortLeaf = cert({ notAfter: new Date('2027-01-01T00:00:00Z') });
      const chain = { certs: [p256Ca], rootResolved: true };
      return sevs([
        chromeP256CaFinding(probe({ cert: longLeaf, chain }), now, 'l'),
        chromeP256CaFinding(probe({ cert: shortLeaf, chain }), now, 'l'),
        chromeP256CaFinding(probe({ chain: undefined }), now, 'l'),
        chromeP256CaFinding(probe({ chain: { certs: [], rootResolved: false } }), now, 'l'),
      ]);
    }
    default:
      throw new Error(`no drift generator for catalog entry ${id}`);
  }
}

describe('methodology catalog severities equal what the rule code reports (every entry)', () => {
  const entries = CHECK_GROUPS.flatMap((g) => g.checks);
  it('has entries to check', () => expect(entries.length).toBeGreaterThan(35));

  it.each(entries.map((c) => [c.id, c] as const))('%s', async (id, entry) => {
    const seen = await observed(id);
    expect(seen.size, `${id}: rule produced nothing`).toBeGreaterThan(0);
    expect([...tokens(entry)].sort(), `${id}: catalog severity "${entry.severity}"`).toEqual(
      [...seen].sort(),
    );
  });
});
