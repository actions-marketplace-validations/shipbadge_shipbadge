import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import {
  BOT_USER_AGENT,
  CONTACT_EMAIL,
  CONTACT_MAILTO,
  CONTACT_URL,
  GOVERNING_LAW,
  OPERATOR_NAME,
  REPO_URL,
  SITE_URL,
  X_HANDLE,
} from '@/lib/site';
import { DEFAULT_SCAN_DAILY_LIMIT } from '@/lib/limits';
import AboutPage from '@/app/about/page';
import DocsPage from '@/app/docs/page';
import { SiteFooter } from '@/components/SiteFooter';
import { SCANNER_USER_AGENT } from '@/lib/scanner/identity';
import {
  EXAMPLE_CACHE_TTL_SEC,
  POPULAR_CACHE_TTL_SEC,
  STALE_MAX_AGE_SEC,
} from '@/lib/exampleTargets';
import robots from '@/app/robots';
import sitemap from '@/app/sitemap';
import PrivacyPage from '@/app/privacy/page';
import BotPage from '@/app/bot/page';
import TermsPage from '@/app/terms/page';
import AcceptableUsePage from '@/app/acceptable-use/page';
import DisclaimerPage from '@/app/disclaimer/page';

const root = process.cwd();
const read = (p: string) => readFileSync(resolve(root, p), 'utf8');
const text = (el: React.ReactElement) =>
  renderToStaticMarkup(el)
    .replace(/<style[\s\S]*?<\/style>/g, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, ' ');

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

describe('site constants', () => {
  it('the bot user agent shown on /bot is the one the scanner sends', () => {
    expect(BOT_USER_AGENT).toBe(SCANNER_USER_AGENT);
  });

  it('public contact is the issues URL; the private contact is the brand mailbox', () => {
    expect(CONTACT_URL).toBe('https://github.com/shipbadge/shipbadge/issues');
    expect(CONTACT_EMAIL).toBe('shipbadge.dev@gmail.com');
    expect(OPERATOR_NAME).toBe('Shipbadge');
    expect(GOVERNING_LAW).toBe('the State of Washington, United States');
  });
});

describe('static files', () => {
  it('routes vulnerability reports privately from every public issue form', () => {
    const dir = '.github/ISSUE_TEMPLATE';
    const config = read(`${dir}/config.yml`);
    expect(config).toContain('blank_issues_enabled: false');
    expect(config).toContain(`${REPO_URL}/security/advisories/new`);
    expect(config).toContain(CONTACT_EMAIL);
    for (const form of ['bug_report', 'feature_request', 'question']) {
      const template = read(`${dir}/${form}.yml`);
      expect(template).toContain('privately');
      expect(template).toContain(`${REPO_URL}/blob/main/SECURITY.md`);
    }
  });

  it('llms.txt documents the free endpoint, the limit and the opt-out', () => {
    const llms = read('public/llms.txt');
    expect(llms).toContain(`POST ${SITE_URL}/api/scan`);
    expect(llms).toContain('{"url"');
    expect(llms).toMatch(/10 scans per day per IP/);
    expect(llms).toContain('User-agent: ShipbadgeBot');
    expect(llms).toContain(BOT_USER_AGENT);
    expect(llms).toContain(CONTACT_URL);
    expect(llms).not.toMatch(/\$\d|token sale|airdrop|mailto:/i);
  });

  it('security.txt lists only private contacts (private reporting and the mailbox), not the issues URL, and has an Expires field', () => {
    const sec = read('public/.well-known/security.txt');
    expect(sec).toContain(`Contact: ${REPO_URL}/security/advisories/new`);
    expect(sec).toContain(`Contact: mailto:${CONTACT_EMAIL}`);
    // Security reports must never be sent to public issues.
    expect(sec).not.toContain(CONTACT_URL);
    expect(sec).not.toMatch(/\/issues/);
    expect(sec).toMatch(/^Expires: \d{4}-\d{2}-\d{2}T/m);
    expect(sec).toContain(`Canonical: ${SITE_URL}/.well-known/security.txt`);
    // The brand mailbox is the only address allowed in it.
    expect(sec.replaceAll(CONTACT_MAILTO, '')).not.toMatch(/mailto:|@/);
  });

  it('robots.txt allows all and the AI crawlers, keeps everyone off /api/ and names the sitemap', () => {
    const r = robots();
    const rules = r.rules as { userAgent: string | string[]; allow: string[]; disallow: string }[];
    expect(r.sitemap).toBe(`${SITE_URL}/sitemap.xml`);
    expect(rules[0].userAgent).toBe('*');
    const agents = rules[1].userAgent as string[];
    expect(agents).toEqual([
      'GPTBot',
      'OAI-SearchBot',
      'ChatGPT-User',
      'ClaudeBot',
      'Claude-User',
      'Claude-SearchBot',
      'PerplexityBot',
      'Perplexity-User',
      'Google-Extended',
      'Applebot-Extended',
      'CCBot',
      'Bytespider',
    ]);
    for (const rule of rules) {
      expect(rule.allow).toEqual(
        expect.arrayContaining(['/', '/openapi.json', '/llms.txt', '/llms-full.txt']),
      );
      expect(rule.disallow).toBe('/api/');
      // /openapi.json lives at the root, so the /api/ rule never covers it.
      expect('/openapi.json'.startsWith(rule.disallow)).toBe(false);
    }
  });

  it('sitemap lists every page under the canonical base', () => {
    expect(sitemap().map((e) => e.url)).toEqual(
      [
        '',
        '/scan',
        '/docs',
        '/about',
        '/methodology',
        '/bot',
        '/acceptable-use',
        '/terms',
        '/privacy',
        '/disclaimer',
      ].map((p) => `${SITE_URL}${p}`),
    );
  });

  it('sitemap gives every page a last-modified date', () => {
    for (const entry of sitemap()) expect(entry.lastModified).toBeInstanceOf(Date);
  });
});

describe('OpenAPI spec and LLM docs', () => {
  const spec = JSON.parse(read('public/openapi.json'));

  it('is OpenAPI 3.1, public (security: []) and served from SITE_URL', () => {
    expect(spec.openapi).toBe('3.1.0');
    expect(spec.security).toEqual([]);
    expect(spec.servers).toEqual([{ url: SITE_URL }]);
    expect(spec['x-rate-limit']).toMatchObject({ scansPerDayPerIp: 3 });
    expect(JSON.stringify(spec['x-rate-limit'])).toMatch(/6 requests per 10 seconds/);
  });

  it('lists the paths with the scan request, response and every error status', () => {
    expect(Object.keys(spec.paths).sort()).toEqual([
      '/api/capabilities',
      '/api/health',
      '/api/mcp',
      '/api/mcp/server-card',
      '/api/scan',
      '/api/share',
      '/badge/{token}',
      '/badge/{token}.svg',
      '/r/{id}',
    ]);
    const scan = spec.paths['/api/scan'].post;
    expect(Object.keys(scan.responses).sort()).toEqual([
      '200',
      '400',
      '403',
      '413',
      '415',
      '429',
      '500',
      '503',
      '504',
    ]);
    expect(scan.responses['403'].content['text/html']).toBeDefined();
    expect(spec.components.schemas.ScanRequest.required).toEqual(['url']);
    const ok = spec.components.schemas.ScanResponse.properties;
    expect(Object.keys(ok)).toEqual([
      'success',
      'report',
      'cached',
      'cachedAt',
      'stale',
      'badge',
      'shareToken',
    ]);
    const codes = spec.components.schemas.Error.properties.code.enum;
    for (const c of [
      'RATE_LIMITED',
      'RATE_LIMITED_BURST',
      'SCANNER_BUSY',
      'PAYLOAD_TOO_LARGE',
      'SSRF_BLOCKED',
      'DNS_NOT_FOUND',
      'INVALID_URL',
      'TARGET_TIMEOUT',
      'TARGET_DENYLISTED',
    ]) {
      expect(codes).toContain(c);
    }
  });

  it('validates complete and partial report fixtures and rejects missing UI fields', () => {
    // Zod resolves local JSON Schema refs under $defs rather than OpenAPI components.
    const schema = z.fromJSONSchema({
      $defs: JSON.parse(
        JSON.stringify(spec.components.schemas).replaceAll('#/components/schemas/', '#/$defs/'),
      ),
      $ref: '#/$defs/ScanResponse',
    });
    const report = buildMockScanReport('https://example.com/');
    const valid = (value: unknown) => schema.safeParse({ success: true, report: value }).success;
    expect(valid(report)).toBe(true);
    const partial = buildMockScanReport('http://example.com/');
    delete partial.aiReadiness;
    partial.meta.partial = { reason: 'timeout', message: 'Time limit reached.' };
    expect(valid(partial)).toBe(true);
    expect(valid({ ...report, disclaimers: undefined })).toBe(false);
    expect(valid({ ...report, meta: { ...report.meta, partial: { reason: 'timeout' } } })).toBe(
      false,
    );
    expect(valid({ ...report, tls: { ...report.tls, version: null } })).toBe(true);
    expect(valid({ ...report, tls: { ...report.tls, pqHybrid: undefined } })).toBe(false);
    for (const key of [
      'scanId',
      'targetUrl',
      'mode',
      'startedAt',
      'completedAt',
      'pagesFetched',
      'durationMs',
    ]) {
      expect(valid({ ...report, meta: { ...report.meta, [key]: undefined } }), key).toBe(false);
    }
    for (const key of Object.keys(report.summary)) {
      expect(valid({ ...report, summary: { ...report.summary, [key]: undefined } }), key).toBe(
        false,
      );
    }
    for (const key of ['description', 'evidence']) {
      expect(
        valid({ ...report, findings: [{ ...report.findings[0], [key]: undefined }] }),
        key,
      ).toBe(false);
    }
  });

  it('documents MCP protocol errors separately from tool failures', () => {
    const responses = spec.paths['/api/mcp'].post.responses;
    expect(responses[200].description).toContain('result.isError');
    for (const code of [-32700, -32600, -32602, -32020, -32022]) {
      expect(responses[400].description).toContain(String(code));
    }
    expect(responses[405].description).toContain('Allow: POST');
    expect(responses[503].description).toContain('Retry-After: 5');
  });

  it('every $ref resolves', () => {
    const refs = [...JSON.stringify(spec).matchAll(/"\$ref":"#\/components\/schemas\/(\w+)"/g)].map(
      (m) => m[1],
    );
    expect(refs.length).toBeGreaterThan(3);
    for (const r of refs) expect(spec.components.schemas[r]).toBeDefined();
  });

  it('llms.txt links the full docs and the spec; llms-full.txt documents the API', () => {
    const llms = read('public/llms.txt');
    expect(llms).toContain(`${SITE_URL}/llms-full.txt`);
    expect(llms).toContain(`${SITE_URL}/openapi.json`);
    const full = read('public/llms-full.txt');
    for (const needle of [
      `POST ${SITE_URL}/api/scan`,
      `${SITE_URL}/openapi.json`,
      CONTACT_URL,
      BOT_USER_AGENT,
      'User-agent: ShipbadgeBot',
      'RATE_LIMITED_BURST',
      'SCANNER_BUSY',
      'PAYLOAD_TOO_LARGE',
      'HTML body (not JSON)',
      '10 scans per day per IP',
      'GET requests only',
      `${SITE_URL}/privacy`,
      `${SITE_URL}/terms`,
      `${SITE_URL}/acceptable-use`,
      `${SITE_URL}/disclaimer`,
    ]) {
      expect(full).toContain(needle);
    }
    expect(full).not.toMatch(/\$\d|token sale|airdrop|mailto:/i);
  });

  it('documents the AI-readiness block and the badge endpoints', () => {
    const report = spec.components.schemas.Report.properties;
    expect(report.aiReadiness).toEqual({ $ref: '#/components/schemas/AiReadiness' });
    const ai = spec.components.schemas.AiReadiness;
    expect(ai.required).toEqual(['score', 'checks', 'bots']);
    expect(ai.properties.bots.additionalProperties.enum).toEqual([
      'allowed',
      'blocked',
      'unspecified',
    ]);
    const check = spec.components.schemas.AiReadinessCheck;
    expect(check.properties.id.enum).toHaveLength(7);
    expect(check.properties.status.enum).toEqual(['pass', 'warn', 'fail', 'n/a']);
    const svg = spec.paths['/badge/{token}.svg'].get;
    expect(svg.responses['200'].content['image/svg+xml']).toBeDefined();
    expect(spec.paths['/badge/{token}'].get.responses['200'].content['text/html']).toBeDefined();
    expect(svg.security).toEqual([]);
  });

  it('llms.txt, llms-full.txt and the capabilities endpoint mention AI-readiness and the badge', async () => {
    for (const file of ['public/llms.txt', 'public/llms-full.txt']) {
      const t = read(file);
      expect(t).toMatch(/AI-readiness/);
      expect(t).toContain(`${SITE_URL}/badge/{token}.svg`);
      expect(t).toMatch(/aiReadiness/);
    }
    expect(read('public/llms-full.txt')).toMatch(/at most 4 extra GET requests/);
    const { GET } = await import('@/app/api/capabilities/route');
    const body = await GET().json();
    expect(body.checks.aiReadiness).toMatchObject({
      reportField: 'report.aiReadiness',
      scoreSeparateFromSecurity: true,
      extraRequestsQuick: 4,
    });
    expect(body.checks.aiReadiness.badge.image).toBe(`${SITE_URL}/badge/{token}.svg`);
    expect(body.checks.tls).toBeDefined();
  });

  it('the MCP server is linked from llms.txt, llms-full.txt, the capabilities endpoint and the spec', async () => {
    for (const file of ['public/llms.txt', 'public/llms-full.txt']) {
      const t = read(file);
      expect(t).toContain(`${SITE_URL}/api/mcp`);
      expect(t).toContain('claude mcp add --transport http shipbadge');
      expect(t).toContain(`${SITE_URL}/.well-known/mcp.json`);
    }
    const { GET } = await import('@/app/api/capabilities/route');
    const body = await GET().json();
    expect(body.agents.mcp).toMatchObject({
      endpoint: `${SITE_URL}/api/mcp`,
      transport: 'streamable-http',
      authentication: 'none',
    });
    expect(spec.paths['/api/mcp'].post.security).toEqual([]);
  });

  it('the capabilities endpoint advertises quick mode only for the passive web checks', async () => {
    const { GET } = await import('@/app/api/capabilities/route');
    const body = await GET().json();
    expect(body.checks.passiveWeb.modes).toEqual(['quick']);
    expect(body.checks.passiveWeb.extraRequestsQuick).toBe(0);
  });

  it('the capabilities endpoint points to the spec', async () => {
    const { GET } = await import('@/app/api/capabilities/route');
    const body = await GET().json();
    expect(body.openapi).toBe(`${SITE_URL}/openapi.json`);
  });
});

describe('Privacy page', () => {
  const privacy = text(createElement(PrivacyPage));

  it('states everything the service actually stores', () => {
    expect(privacy).toMatch(/pseudonymous keyed hash of your IP address/);
    expect(privacy).toMatch(/hostname that was scanned/);
    expect(privacy).toMatch(/kept for 14 days/);
    expect(privacy).toMatch(/normally cached for up to 10 minutes/);
    expect(privacy).toMatch(/stored for up to 2 days/);
    expect(privacy).toMatch(/redacted previews of any secrets/);
    expect(privacy).toMatch(/IPv4 \/24 or an IPv6 \/48/);
    expect(privacy).toMatch(/aggregate, anonymous statistics/);
    expect(privacy).toMatch(/no accounts/i);
    expect(privacy).toMatch(/no payment data/);
    expect(privacy).toContain('Last updated: December 13, 2026');
    expect(privacy).toContain(CONTACT_EMAIL);
  });

  it('names the cache exceptions the code has (lib/exampleTargets.ts) and keeps the retention periods', () => {
    // EXAMPLE_CACHE_TTL_SEC (26 h), POPULAR_CACHE_TTL_SEC (60 min), STALE_MAX_AGE_SEC (2 days)
    expect(EXAMPLE_CACHE_TTL_SEC).toBe(26 * 60 * 60);
    expect(POPULAR_CACHE_TTL_SEC).toBe(60 * 60);
    expect(STALE_MAX_AGE_SEC).toBe(2 * 24 * 60 * 60);
    expect(privacy).toMatch(/example sites .* shown for up to 26 hours/);
    expect(privacy).toMatch(
      /at least 3 different networks .* keeps its report for up to 60 minutes/,
    );
    expect(privacy).toMatch(
      /reached its daily scan limit, its latest stored report, up to 2 days old, is shown/,
    );
    expect(privacy).not.toMatch(/(?<!normally )cached for up to 10 minutes/);
    // Scan records 14 days, cached reports 2 days, shared reports 30 days.
    expect(privacy).toMatch(/kept for 14 days/);
    expect(privacy).toMatch(/Cached reports are stored for up to 2 days/);
    expect(privacy).toMatch(/expire after 30 days/);
  });

  it('describes the interest question accurately: a flag on the pseudonymous record, a daily total, no email, IP, user agent or referrer', () => {
    expect(privacy).toMatch(/Team tier interest question/);
    expect(privacy).toMatch(/sets a flag on your existing pseudonymous rate-limit record/);
    expect(privacy).toMatch(/deleted with the rate-limit counters after the previous UTC day/);
    expect(privacy).toMatch(/a date and two numbers/);
    expect(privacy).toMatch(/no email address, IP address, user agent or referrer/);
    expect(privacy).not.toMatch(/anonymous count|no personal data/i);
  });

  it('does not claim or use Google Analytics', () => {
    expect(privacy).toMatch(/do not use Google Analytics/);
    expect(privacy).not.toMatch(/we use Google Analytics/i);
  });
});

describe('Legal and bot pages', () => {
  const pages = {
    bot: BotPage,
    terms: TermsPage,
    aup: AcceptableUsePage,
    disclaimer: DisclaimerPage,
    privacy: PrivacyPage,
  };

  it.each(Object.entries(pages))(
    '%s has the right brand, and no email but the brand mailbox',
    (name, Page) => {
      const t = text(createElement(Page));
      expect(t).toContain('Shipbadge');
      expect(t).not.toMatch(/token sale|airdrop/i);
      // Only the Terms carry a governing-law clause.
      if (name !== 'terms') expect(t).not.toMatch(/governing law|jurisdiction/i);
      expect(t.replaceAll(CONTACT_EMAIL, '')).not.toMatch(/@\w+\.\w+/);
    },
  );

  it('terms name the operator, the governing law and the private contact', () => {
    const t = text(createElement(TermsPage));
    expect(t).toContain(`Shipbadge is run by ${OPERATOR_NAME}`);
    expect(t).toContain(`governed by the laws of ${GOVERNING_LAW}`);
    expect(t).toContain(CONTACT_EMAIL);
  });

  it('the bot page shows the user agent, and the opt-out group', () => {
    const t = text(createElement(BotPage));
    expect(t).toContain(BOT_USER_AGENT);
    expect(t).toContain('User-agent: ShipbadgeBot Disallow: /');
    expect(t).toMatch(/GET requests/);
    expect(t).toMatch(/robots\.txt first/);
    expect(t).toMatch(/do not follow per-path robots rules/);
  });

  it('discloses scheduled example refreshes and the private abuse contact', () => {
    for (const copy of [
      text(createElement(BotPage)),
      text(createElement(AcceptableUsePage)),
      read('README.md'),
      read('public/llms.txt'),
      read('public/llms-full.txt'),
    ]) {
      expect(copy).toMatch(/scheduled daily refresh of the (scanner's )?example sites/);
      expect(copy).toContain(CONTACT_EMAIL);
    }
  });

  it('disclaimer keeps its December 9, 2026 date (its text did not change)', () => {
    expect(text(createElement(pages.disclaimer))).toContain('Last updated: December 9, 2026');
  });

  it.each(['terms', 'aup', 'privacy'] as const)(
    '%s shows December 13, 2026 (contact guidance updated)',
    (key) => {
      expect(text(createElement(pages[key]))).toContain('Last updated: December 13, 2026');
    },
  );
});

describe('About and Docs pages', () => {
  it('/about states the product, every way to run it and the contacts, from the site constants', () => {
    const t = text(createElement(AboutPage));
    expect(t).toMatch(/free, passive, read-only security scan for AI-built apps/);
    expect(t).toMatch(/security score and an AI-ready score, with a fix for every finding/);
    for (const s of [
      'npx shipbadge',
      'shipbadge/shipbadge@v1',
      `${SITE_URL}/api/mcp`,
      'com.shipbadge/shipbadge',
      CONTACT_EMAIL,
      CONTACT_URL,
      X_HANDLE,
      REPO_URL,
    ])
      expect(t).toContain(s);
  });

  it('/docs covers the web, CLI, Action, MCP server and API with the published names', () => {
    const t = text(createElement(DocsPage));
    for (const s of [
      'npx shipbadge https://staging.your-app.example --fail-on high',
      'uses: shipbadge/shipbadge@v1',
      `claude mcp add --transport http shipbadge ${SITE_URL}/api/mcp`,
      'com.shipbadge/shipbadge',
      `curl -X POST ${SITE_URL}/api/scan`,
      '/openapi.json',
      '/llms-full.txt',
      `${DEFAULT_SCAN_DAILY_LIMIT} scans a day per IP address`,
    ])
      expect(t).toContain(s);
  });

  it('the footer links both pages and shows the contact email next to "Contact and issues"', () => {
    const t = text(createElement(SiteFooter));
    const html = renderToStaticMarkup(createElement(SiteFooter));
    expect(html).toContain('href="/about"');
    expect(html).toContain('href="/docs"');
    expect(html).toContain(`href="${CONTACT_MAILTO}"`);
    expect(t).toContain(`Contact and issues ${CONTACT_EMAIL}`);
  });
});

describe('home page order', () => {
  it('leads with the scan; the quantum section comes after the agent tooling', () => {
    const page = read('app/page.tsx');
    const order = [
      '<HeroSection />',
      '<StepsSection />',
      '<AgentsSection />',
      '<QuantumSection />',
      '<FaqSection />',
    ].map((s) => page.indexOf(s));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    const hero = read('components/landing/Hero.tsx');
    expect(hero).not.toMatch(/sectionHref\('quantum'\)|Quantum-safe/);
    expect(hero).toMatch(/free security score and AI-ready score/);
    expect(hero).toMatch(/fix for every/);
    expect(hero).toMatch(/CLI, GitHub Action and MCP server/);
  });
});

describe('hygiene of shipped sources', () => {
  const dirs = ['app', 'components', 'lib/ui', 'public'];
  const files = dirs.flatMap((d) => walk(resolve(root, d))).filter((f) => !f.endsWith('.png'));

  it('has no social handle, email (but the brand mailbox), price, payment wording or local path', () => {
    const bad =
      /x\.com\/|twitter\.com\/|t\.me\/|mailto:|\/Users\/|@(gmail|yahoo|outlook|hotmail|icloud|proton)\.|token sale|airdrop|googletagmanager|gtag\(|google-analytics/i;
    // Static contact files cannot import the brand mailbox from lib/site.ts.
    const hits = files.filter((f) =>
      bad.test(
        readFileSync(f, 'utf8').replaceAll(CONTACT_MAILTO, '').replaceAll(CONTACT_EMAIL, ''),
      ),
    );
    expect(hits).toEqual([]);
  });

  it('keeps the owner and the contact route in one place (lib/site.ts)', () => {
    const hits = files.filter(
      (f) => !f.endsWith('lib/site.ts') && /github\.com\/shipbadge/.test(readFileSync(f, 'utf8')),
    );
    // Static text files cannot import a constant; test/site.test.tsx pins them to CONTACT_URL.
    expect(hits.map((f) => f.replace(root + '/', '')).sort()).toEqual([
      'public/.well-known/security.txt',
      'public/llms-full.txt',
      'public/llms.txt',
    ]);
  });
});
