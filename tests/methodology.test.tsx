import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import MethodologyPage, { metadata } from '@/app/methodology/page';
import sitemap from '@/app/sitemap';
import { SITE_URL } from '@/lib/site';
import { CHECK_GROUPS } from '@/lib/scanner/checkCatalog';
import { NO_PENALTY_RULES, SEVERITY_PENALTY, TRUST_SCORE_CAPS } from '@/lib/scanner/scoring';
import { AI_PATHS, AI_WEIGHTS, AI_LABELS } from '@/lib/scanner/rules/aiReadiness';
import { BADGE_MIN_SCORE } from '@/lib/badge/eligibility';
import { BADGE_TTL_SEC } from '@/lib/server/badge';
import { QUICK_PATH_PROBES, SENSITIVE_PATH_PROBES } from '@/lib/scanner/rules/paths';
import { SECURITY_HEADERS } from '@/lib/scanner/rules/headers';
import { analyzeCookies } from '@/lib/scanner/rules/cookies';
import { analyzeMixedContent } from '@/lib/scanner/rules/mixedContent';
import { analyzeSri } from '@/lib/scanner/rules/sri';
import { analyzeDnsHygiene, type DnsResolver } from '@/lib/scanner/rules/dnsHygiene';
import { evaluateSecurityTxt } from '@/lib/scanner/rules/securityTxt';
import { buildAiFixPrompt } from '@/lib/ui/fixPrompt';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import { JsonLd } from '@/components/JsonLd';

const root = process.cwd();
const read = (p: string) => readFileSync(resolve(root, p), 'utf8');
const html = renderToStaticMarkup(createElement(MethodologyPage));
const text = html
  .replace(/<style[\s\S]*?<\/style>/g, '')
  .replace(/<script[\s\S]*?<\/script>/g, '')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"')
  .replace(/&#x27;/g, "'")
  .replace(/&amp;/g, '&')
  .replace(/\s+/g, ' ');

describe('/methodology page: numbers come from the scanner code', () => {
  it('lists every severity penalty, trust cap, AI weight and the badge rules', () => {
    for (const [sev, pts] of Object.entries(SEVERITY_PENALTY)) {
      expect(text).toContain(`${sev} finding -${pts}`);
    }
    for (const cap of Object.values(TRUST_SCORE_CAPS)) expect(text).toContain(`max ${cap}`);
    for (const [id, w] of Object.entries(AI_WEIGHTS)) {
      expect(text).toContain(`${AI_LABELS[id as keyof typeof AI_LABELS]} ${w} points`);
    }
    expect(text).toContain(`at least ${BADGE_MIN_SCORE}`);
    expect(text).toContain(`valid for ${BADGE_TTL_SEC / 86_400} days`);
    for (const r of NO_PENALTY_RULES) expect(text).toContain(r);
  });

  it('describes grading, renormalisation, independence and the safety model', () => {
    expect(text).toMatch(/A from 90/);
    expect(text).toMatch(/left out and the remaining weights are scaled up to 100/);
    expect(text).toMatch(/never change it, and it never changes the security score/);
    expect(text).toMatch(/GET requests only/);
    expect(text).toMatch(/robots\.txt is read first/);
    expect(text).toMatch(/Active testing/);
    expect(text).toMatch(/Authenticated testing/);
  });

  it('shows every catalogued check, including every exposed-file probe and security header', () => {
    for (const g of CHECK_GROUPS) {
      expect(html).toContain(`id="group-${g.id}"`);
      for (const c of g.checks) expect(html).toContain(`data-check-id="${c.id}"`);
    }
    const ids = CHECK_GROUPS.flatMap((g) => g.checks.map((c) => c.id));
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of SENSITIVE_PATH_PROBES) expect(ids).toContain(`path.${p.path}`);
    for (const h of SECURITY_HEADERS) expect(ids).toContain(`header.${h.name}`);
  });

  it('describes per-check finding counts accurately and uses AI_PATHS for the quick probes', () => {
    expect(text).toMatch(/one finding per distinct value per location/);
    expect(text).toMatch(/one finding per exposed source map/);
    expect(text).toMatch(/every other check gives at most one finding per kind/);
    expect(text).not.toMatch(/Each check reports at most one finding per kind/);
    for (const p of [
      AI_PATHS.llms[0],
      AI_PATHS.sitemapDefault,
      AI_PATHS.apiSchemaQuick[0],
      AI_PATHS.agentQuick[0],
    ]) {
      expect(text).toContain(p);
    }
  });

  it('weights and score caps are in labelled groups, not a dl with its own aria-label', () => {
    expect(html).not.toMatch(/<dl[^>]*aria-label/);
    expect(html).toMatch(/role="group"[^>]*aria-label="Penalty per finding by severity"/);
  });

  it('shares the quick path list with the engine and marks the rest deep only', () => {
    for (const p of SENSITIVE_PATH_PROBES) {
      const entry = CHECK_GROUPS.flatMap((g) => g.checks).find((c) => c.id === `path.${p.path}`);
      expect(Boolean(entry?.deepOnly), p.path).toBe(!QUICK_PATH_PROBES.includes(p.path));
    }
  });

  it('marks quick-mode checks vs deep-only and DNS checks', () => {
    const deep = CHECK_GROUPS.flatMap((g) => g.checks).filter((c) => c.deepOnly);
    expect(deep.map((c) => c.id)).toContain('info.security_txt_present');
    expect(text).toContain('deep only');
    expect(text).toContain('DNS lookup');
  });
});

describe('catalog matches what the rules really report (no drift)', () => {
  const catalog = new Map(CHECK_GROUPS.flatMap((g) => g.checks).map((c) => [c.id, c]));
  const U = 'https://app.test/';
  const h = new Headers();
  h.append('set-cookie', 'session=1');
  h.append('set-cookie', 'theme=dark');
  const err = (code: string) => Object.assign(new Error(code), { code });
  const dnsNone: DnsResolver = {
    resolveTxt: async () => {
      throw err('ENODATA');
    },
    resolveMx: async () => [{ exchange: 'mx.app.test', priority: 1 }],
    resolveCaa: async () => [],
  };
  const dnsNoMx: DnsResolver = {
    resolveTxt: async (n) => (n.startsWith('_dmarc') ? [['v=DMARC1; p=none']] : []),
    resolveMx: async () => {
      throw err('ENODATA');
    },
    resolveCaa: async () => [],
  };

  it('every new finding has a catalog entry with the same severity', async () => {
    const found = [
      ...analyzeCookies(h, U, true),
      ...analyzeMixedContent(
        '<script src="http://a.test/x.js"></script><form action="http://a.test/"></form><img src="http://a.test/i.png">',
        U,
        true,
      ),
      ...analyzeSri('<script src="https://c.other.test/y.js"></script>', U),
      ...(await analyzeDnsHygiene('app.test', dnsNone)),
      ...(await analyzeDnsHygiene('app.test', dnsNoMx)),
      evaluateSecurityTxt(200, 'Contact: https://app.test/r', U, 'text/plain')!,
    ];
    expect(found.length).toBeGreaterThanOrEqual(11);
    for (const f of found) {
      expect(f.ruleId, f.title).toBeDefined();
      const entry = catalog.get(f.ruleId!);
      expect(entry, f.ruleId).toBeDefined();
      expect(String(entry!.severity).match(/critical|high|medium|low|info/g), f.ruleId).toContain(
        f.severity,
      );
      expect(['critical', 'high']).not.toContain(f.severity);
    }
    for (const id of catalog.keys()) {
      if (/^(cookies|mixed|sri|dns)\./.test(id)) {
        expect(
          found.map((f) => f.ruleId),
          id,
        ).toContain(id);
      }
    }
  });
});

describe('metadata, JSON-LD and discovery', () => {
  it('has metadata with the canonical URL', () => {
    expect(metadata.alternates?.canonical).toBe(`${SITE_URL}/methodology`);
    expect(String(metadata.description)).toMatch(/security score/);
  });

  it('emits WebPage and BreadcrumbList JSON-LD', () => {
    const m = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(html);
    expect(m).not.toBeNull();
    const graph = JSON.parse(m![1])['@graph'] as { '@type': string; url?: string }[];
    expect(graph.map((n) => n['@type'])).toEqual(['WebPage', 'BreadcrumbList']);
    expect(graph[0].url).toBe(`${SITE_URL}/methodology`);
    expect(renderToStaticMarkup(createElement(JsonLd, { data: {} }))).toContain('ld+json');
  });

  it('is in the sitemap, llms.txt, llms-full.txt and the OpenAPI description', () => {
    expect(sitemap().map((e) => e.url)).toContain(`${SITE_URL}/methodology`);
    for (const f of ['public/llms.txt', 'public/llms-full.txt']) {
      expect(read(f)).toContain(`${SITE_URL}/methodology`);
    }
    expect(JSON.parse(read('public/openapi.json')).info.description).toContain(
      `${SITE_URL}/methodology`,
    );
  });

  it('llms files mention each new check family and keep the quick request budget', () => {
    const full = read('public/llms-full.txt');
    for (const needle of [
      'Cookie flags',
      'Mixed content',
      'Subresource Integrity',
      'DMARC',
      'SPF',
      'CAA',
      'security.txt',
      'Quick scans never request it',
    ]) {
      expect(full).toContain(needle);
    }
    for (const needle of ['cookie flags', 'Mixed content', 'Subresource Integrity', 'DMARC']) {
      expect(read('public/llms.txt')).toContain(needle);
    }
    expect(full).toMatch(/at most 4 extra GET requests/);
    expect(full).toContain('v=spf1 -all');
  });

  it('llms-full.txt marks the deep-only checks the way the methodology does', () => {
    const lines = read('public/llms-full.txt').split('\n');
    const lineWith = (needle: string) => lines.find((l) => l.includes(needle)) ?? '';
    const deepPaths = SENSITIVE_PATH_PROBES.map((p) => p.path).filter(
      (p) => !QUICK_PATH_PROBES.includes(p),
    );
    expect(deepPaths.length).toBeGreaterThan(0);
    for (const path of deepPaths) {
      // Each deep-only path is listed after the "(every scan)" part of its line, under "deep scans only".
      const line = lineWith(` ${path}`);
      expect(line, path).toMatch(/deep scans only/);
      expect(line.indexOf(path), path).toBeGreaterThan(line.indexOf('(every scan)'));
    }
    for (const path of QUICK_PATH_PROBES) {
      const line = lineWith(` ${path}`);
      expect(line.indexOf(path), path).toBeLessThan(line.indexOf('(every scan)'));
    }
    expect(lineWith('Public source maps')).toMatch(/deep scans only/);
    expect(lineWith('Supabase anonymous reads')).toMatch(/deep scans only/);
  });

  it('the footer and the report view link to it', () => {
    expect(read('components/SiteFooter.tsx')).toContain('href="/methodology"');
    expect(read('components/ReportView.tsx')).toContain('href="/methodology"');
    expect(read('components/ReportView.tsx')).toContain('How scoring works');
  });

  it('uses no client-only code in the page itself', () => {
    expect(read('app/methodology/page.tsx')).not.toMatch(/['"]use client['"]|useState|useEffect/);
  });
});

describe('AI fix prompt carries the new findings', () => {
  it('lists remediation for cookie, mixed-content and DNS findings', async () => {
    const report = buildMockScanReport('https://app.test/');
    const findings = [
      ...analyzeCookies(new Headers([['set-cookie', 'session=1']]), 'https://app.test/', true),
      ...analyzeMixedContent(
        '<script src="http://a.test/x.js"></script>',
        'https://app.test/',
        true,
      ),
      ...(await analyzeDnsHygiene('app.test', {
        ...({} as DnsResolver),
        resolveTxt: async () => {
          throw Object.assign(new Error('x'), { code: 'ENODATA' });
        },
        resolveMx: async () => [],
        resolveCaa: async () => [],
      })),
    ];
    const prompt = buildAiFixPrompt({ ...report, findings: findings as never });
    expect(prompt).toContain('Session cookies missing security flags');
    expect(prompt).toContain('Fix: Set Secure; HttpOnly; SameSite=Lax');
    expect(prompt).toContain('Mixed content');
    expect(prompt).toContain('No DMARC record');
    expect(prompt).toMatch(/Fix: Publish a TXT record at _dmarc\.app\.test/);
  });
});
