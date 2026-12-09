/** Cookie, mixed-content, SRI, DNS and security.txt checks inside the engine (no network). */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { SafeFetchResult } from '../lib/scanner/fetcher';
import type { ScanEngineOptions, TlsProbeResult } from '../lib/scanner/types';
import type { DnsResolver } from '../lib/scanner/rules/dnsHygiene';

type Route = { status?: number; body: string; contentType?: string; setCookie?: string[] };
const h = vi.hoisted(() => ({ routes: new Map<string, Route>(), calls: [] as string[] }));

vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: async (raw: string) => new URL(raw) };
});
vi.mock('../lib/scanner/fetcher', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/fetcher')>();
  return {
    ...actual,
    isAllowedByRobots: async () => true,
    safeFetch: async (url: string): Promise<SafeFetchResult> => {
      h.calls.push(url);
      const r = h.routes.get(url);
      const headers = new Headers({ 'content-type': r?.contentType ?? 'text/plain' });
      for (const c of r?.setCookie ?? []) headers.append('set-cookie', c);
      return {
        url,
        status: r?.status ?? 404,
        headers,
        bodyText: r?.body ?? 'Not found',
        contentType: r?.contentType ?? 'text/plain',
      };
    },
  };
});

import { runExposureScan } from '../lib/scanner/engine';
import { clearRobotsText } from '../lib/scanner/robotsText';
import { scoreFromFindings } from '../lib/scanner/scoring';
import { badgeBlockers } from '../lib/badge/eligibility';

const ORIGIN = 'https://shop.example.com';
const DAY = 86_400_000;
const tlsProbe = async (): Promise<TlsProbeResult> => ({
  host: 'shop.example.com',
  port: 443,
  protocol: 'TLSv1.3',
  pqOffered: true,
  negotiatedGroupId: 0x11ec,
  authorized: true,
  cert: {
    subject: 'shop.example.com',
    issuer: 'Test CA',
    keyType: 'EC',
    curve: 'P-384',
    keyBits: 384,
    notBefore: new Date(Date.now() - 10 * DAY),
    notAfter: new Date(Date.now() + 80 * DAY),
  },
});
const WORDS = Array.from({ length: 250 }, (_, i) => `word${i}`).join(' ');
const PAGE = (extra = '') =>
  `<!doctype html><html><head><meta name="description" content="d"/><link rel="canonical" href="/"/></head><body>${extra}<p>${WORDS}</p></body></html>`;
const home = (extra = '', setCookie: string[] = []) =>
  h.routes.set(`${ORIGIN}/`, {
    status: 200,
    body: PAGE(extra),
    contentType: 'text/html',
    setCookie,
  });
const goodDns: DnsResolver = {
  resolveTxt: async (n) =>
    n.startsWith('_dmarc.') ? [['v=DMARC1; p=reject']] : [['v=spf1 include:mail.test -all']],
  resolveMx: async () => [{ exchange: 'mx.example.com', priority: 1 }],
  resolveCaa: async () => [{ critical: 0, issue: 'letsencrypt.org' }],
};
const scan = (opts: Partial<ScanEngineOptions> = {}) =>
  runExposureScan(`${ORIGIN}/`, { mode: 'quick', tlsProbe, dnsResolver: goodDns, ...opts });
const ruleIds = (r: Awaited<ReturnType<typeof scan>>) =>
  r.findings.map((f) => f.ruleId).filter(Boolean);

beforeEach(() => {
  h.routes.clear();
  h.calls.length = 0;
  clearRobotsText();
  home();
});

describe('engine: new passive checks', () => {
  it('reports cookie, mixed-content and SRI findings from the page already fetched', async () => {
    home(
      '<script src="http://cdn.other.test/a.js"></script><script src="https://cdn.jsdelivr.net/x.js"></script><img src="http://i.test/a.png">',
      ['session=abc123; Path=/', 'theme=dark'],
    );
    const r = await scan();
    expect(ruleIds(r)).toEqual(
      expect.arrayContaining([
        'cookies.session_flags',
        'cookies.flags',
        'mixed.active',
        'mixed.passive',
        'sri.missing',
      ]),
    );
    expect(JSON.stringify(r)).not.toContain('abc123');
  });

  it('quick mode adds 0 requests to the target (same GETs as before: page, 3 paths, 4 AI probes)', async () => {
    home('<img src="http://i.test/a.png"><form action="http://i.test/"></form>', ['sid=1']);
    await scan();
    expect(h.calls).toHaveLength(8);
    expect(h.calls.some((u) => u.endsWith('security.txt'))).toBe(false);
  });

  it('deep mode fetches security.txt once and reports it as a free info note', async () => {
    h.routes.set(`${ORIGIN}/.well-known/security.txt`, {
      status: 200,
      body: 'Contact: https://shop.example.com/report\nExpires: 2027-06-01T00:00:00Z\n',
    });
    const r = await scan({ mode: 'deep' });
    expect(h.calls.filter((u) => u.endsWith('/.well-known/security.txt'))).toHaveLength(1);
    const note = r.findings.find((f) => f.ruleId === 'info.security_txt_present');
    expect(note?.severity).toBe('info');
    expect(scoreFromFindings([note!])).toBe(100);
  });

  it('DNS findings come from the injected resolver and are bounded; failures are silent', async () => {
    const none: DnsResolver = {
      resolveTxt: async () => {
        throw Object.assign(new Error('x'), { code: 'ENOTFOUND' });
      },
      resolveMx: async () => [{ exchange: 'mx.example.com', priority: 1 }],
      resolveCaa: async () => {
        throw Object.assign(new Error('x'), { code: 'ENODATA' });
      },
    };
    const r = await scan({ dnsResolver: none });
    expect(ruleIds(r)).toEqual(
      expect.arrayContaining(['dns.dmarc_missing', 'dns.spf_missing', 'dns.caa_missing']),
    );
    const broken: DnsResolver = {
      resolveTxt: async () => {
        throw Object.assign(new Error('x'), { code: 'ESERVFAIL' });
      },
      resolveMx: async () => {
        throw Object.assign(new Error('x'), { code: 'ESERVFAIL' });
      },
      resolveCaa: async () => {
        throw Object.assign(new Error('x'), { code: 'ESERVFAIL' });
      },
    };
    expect(
      ruleIds(await scan({ dnsResolver: broken })).some((id) => String(id).startsWith('dns.')),
    ).toBe(false);
  });

  it('a hung DNS server cannot stall the scan beyond the DNS limit', async () => {
    const hang: DnsResolver = {
      resolveTxt: () => new Promise(() => {}),
      resolveMx: () => new Promise(() => {}),
      resolveCaa: () => new Promise(() => {}),
    };
    const t0 = Date.now();
    const r = await scan({ dnsResolver: hang });
    expect(Date.now() - t0).toBeLessThan(5_000);
    expect(ruleIds(r).some((id) => String(id).startsWith('dns.'))).toBe(false);
  });

  it('the AI-ready score does not depend on the new checks', async () => {
    const clean = await scan();
    home('<script src="http://cdn.other.test/a.js"></script>', ['sid=1']);
    const dirty = await scan({ dnsResolver: { ...goodDns, resolveCaa: async () => [] } });
    expect(dirty.summary.score).toBeLessThan(clean.summary.score);
    expect(dirty.aiReadiness!.score).toBe(clean.aiReadiness!.score);
  });

  it('new findings are never critical or high, so they cannot block the badge by severity', async () => {
    home(
      '<script src="http://a.test/x.js"></script><form action="http://a.test/"></form><img src="http://a.test/i.png"><script src="https://c.other.test/y.js"></script>',
      ['sid=1', 'a=1'],
    );
    const r = await scan({ dnsResolver: { ...goodDns, resolveTxt: async () => [] } });
    const added = r.findings.filter((f) => /^(cookies|mixed|sri|dns)\./.test(f.ruleId ?? ''));
    expect(added.length).toBeGreaterThan(3);
    expect(added.every((f) => f.severity !== 'critical' && f.severity !== 'high')).toBe(true);
    expect(badgeBlockers(r)).not.toContain('severity');
  });
});

describe('engine: security.txt budget', () => {
  it('is still requested in deep mode when the page budget is used up', async () => {
    h.routes.set(`${ORIGIN}/.well-known/security.txt`, {
      status: 200,
      body: 'Contact: https://shop.example.com/report\n',
    });
    const r = await scan({ mode: 'deep', maxPages: 2 });
    expect(r.findings.some((f) => f.ruleId === 'info.security_txt_present')).toBe(true);
  });
});

describe('engine: deep scan order', () => {
  it('requests security.txt after the AI-readiness probes, so it cannot starve them', async () => {
    h.routes.set(`${ORIGIN}/.well-known/security.txt`, { status: 200, body: 'Contact: x\n' });
    await scan({ mode: 'deep' });
    const at = (suffix: string) => h.calls.findIndex((u) => u.endsWith(suffix));
    const sec = at('/.well-known/security.txt');
    expect(sec).toBeGreaterThan(-1);
    for (const ai of ['/llms.txt', '/openapi.json', '/.well-known/mcp.json']) {
      expect(at(ai), ai).toBeGreaterThan(-1);
      expect(at(ai), ai).toBeLessThan(sec);
    }
  });
});

describe('engine: page-level checks share one tag walk and the response headers', () => {
  it('a CSP upgrade-insecure-requests meta tag skips mixed images but a form stays', async () => {
    home(
      '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests"><img src="http://i.test/a.png"><form action="http://f.test/"></form>',
    );
    const r = await scan();
    expect(ruleIds(r)).toContain('mixed.form_action');
    expect(ruleIds(r)).not.toContain('mixed.passive');
    expect(r.findings.find((f) => f.ruleId === 'mixed.form_action')?.severity).toBe('low');
  });

  it('a relative script resolves against <base href> for SRI', async () => {
    home('<base href="https://cdn.other.test/lib/"><script src="a.js"></script>');
    expect(ruleIds(await scan())).toContain('sri.missing');
  });

  it('CAA missing does not change the score', async () => {
    const withCaa = await scan();
    const noCaa = await scan({ dnsResolver: { ...goodDns, resolveCaa: async () => [] } });
    expect(noCaa.findings.some((f) => f.ruleId === 'dns.caa_missing')).toBe(true);
    expect(noCaa.summary.score).toBe(withCaa.summary.score);
  });
});
