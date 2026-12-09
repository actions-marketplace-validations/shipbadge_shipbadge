/** AI-readiness inside the engine: GET budget, SPA guards, security score independence, robots gate. */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

type Route = { status?: number; body: string; contentType?: string };
const h = vi.hoisted(() => ({ routes: new Map<string, Route>(), calls: [] as string[] }));

vi.mock('../lib/scanner/ssrf', () => {
  class SsrfBlockedError extends Error {}
  return {
    SsrfBlockedError,
    validateScanTarget: async (raw: string) => new URL(raw),
    assertPublicHttpUrl: (raw: string) => new URL(raw),
    resolveAndAssertPublic: async () => undefined,
    resolvePublicAddresses: async () => [{ address: '127.0.0.1', family: 4 }],
  };
});

vi.mock('../lib/scanner/fetcher', () => ({
  isAllowedByRobots: async () => true,
  safeFetch: async (url: string) => {
    h.calls.push(url);
    const r = h.routes.get(url);
    return {
      url,
      status: r?.status ?? 404,
      headers: new Headers({ 'content-type': r?.contentType ?? 'text/plain' }),
      bodyText: r?.body ?? 'Not found',
      contentType: r?.contentType ?? 'text/plain',
    };
  },
}));

import { runExposureScan } from '../lib/scanner/engine';
import { rememberRobotsText, clearRobotsText } from '../lib/scanner/robotsText';

const ORIGIN = 'http://shop.test';
const WORDS = (n: number) => Array.from({ length: n }, (_, i) => `word${i}`).join(' ');
const PAGE = `<!doctype html><html><head><meta name="description" content="d"/><link rel="canonical" href="/"/></head><body><p>${WORDS(250)}</p></body></html>`;
const route = (path: string, body: string, contentType = 'text/plain', status = 200) =>
  h.routes.set(`${ORIGIN}${path}`, { status, body, contentType });
const AI_PATHS = [
  '/llms.txt',
  '/sitemap.xml',
  '/openapi.json',
  '/.well-known/mcp.json',
  '/llms-full.txt',
  '/swagger.json',
  '/v3/api-docs',
  '/.well-known/ai-plugin.json',
  '/.well-known/agent.json',
];
const aiCalls = () => h.calls.filter((u) => AI_PATHS.includes(new URL(u).pathname));

beforeEach(() => {
  h.routes.clear();
  h.calls.length = 0;
  clearRobotsText();
  route('/', PAGE, 'text/html');
});

describe('engine: AI-readiness block', () => {
  it('quick scan: aiReadiness on the report, exactly 4 extra GETs, all inside the pinned fetcher', async () => {
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.aiReadiness).toBeDefined();
    expect(report.aiReadiness!.checks.map((c) => c.id)).toEqual([
      'crawler_policy',
      'llms_txt',
      'content_without_js',
      'sitemap',
      'structured_data',
      'api_schema',
      'agent_discovery',
    ]);
    expect(
      aiCalls()
        .map((u) => new URL(u).pathname)
        .sort(),
    ).toEqual(['/.well-known/mcp.json', '/llms.txt', '/openapi.json', '/sitemap.xml']);
    // Whole quick scan: page + 3 sensitive-path probes + 4 AI probes. The robots.txt fetch is the
    // (mocked) gate and is reused, not repeated.
    expect(h.calls).toHaveLength(8);
    expect(h.calls.some((u) => u.endsWith('/robots.txt'))).toBe(false);
  });

  it('deep mode runs the longer lists', async () => {
    await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(aiCalls().length).toBe(9);
  });

  it('reuses the robots.txt text the fetcher already read (bots + Sitemap: line)', async () => {
    rememberRobotsText(
      ORIGIN,
      'User-agent: GPTBot\nDisallow: /\nSitemap: http://shop.test/maps.xml\n',
      60_000,
    );
    route(
      '/maps.xml',
      '<urlset><url><loc>http://shop.test/</loc></url></urlset>',
      'application/xml',
    );
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.aiReadiness!.bots.GPTBot).toBe('blocked');
    expect(report.aiReadiness!.checks.find((c) => c.id === 'sitemap')!.status).toBe('pass');
    expect(h.calls).toContain(`${ORIGIN}/maps.xml`);
    expect(h.calls).not.toContain(`${ORIGIN}/sitemap.xml`);
  });

  it('SPA fallback guard: an app that serves index.html for every path gets n/a, not findings', async () => {
    for (const p of ['/llms.txt', '/sitemap.xml', '/openapi.json', '/.well-known/mcp.json']) {
      route(p, PAGE, 'text/html');
    }
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    const status = Object.fromEntries(report.aiReadiness!.checks.map((c) => [c.id, c.status]));
    expect(status).toMatchObject({
      llms_txt: 'warn',
      sitemap: 'warn',
      api_schema: 'n/a',
      agent_discovery: 'n/a',
    });
    expect(report.findings.filter((f) => f.ruleId?.startsWith('ai.'))).toEqual([]);
  });

  it('security findings from checks 2, 6 and 7 land in findings[] with their severity', async () => {
    route('/llms.txt', '# Shop\n- [Admin](/admin/panel)\n');
    route(
      '/openapi.json',
      JSON.stringify({ openapi: '3.1.0', paths: { '/admin/x': { get: {} } } }),
      'application/json',
    );
    route(
      '/.well-known/mcp.json',
      JSON.stringify({ name: 'x', tools: [{ name: 'a' }] }),
      'application/json',
    );
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    const bySev = Object.fromEntries(
      report.findings.filter((f) => f.ruleId?.startsWith('ai.')).map((f) => [f.ruleId, f.severity]),
    );
    expect(bySev).toEqual({
      'ai.llms_txt_exposes_private': 'medium',
      'ai.api_schema_internal_routes': 'medium',
      'ai.agent_manifest_no_auth': 'medium',
    });
    expect(report.summary.score).toBeLessThan(100);
  });

  it('the AI-ready score never changes the security score', async () => {
    const poor = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    // Same security surface, much better AI-readiness (llms.txt, sitemap, schema, manifest).
    route('/llms.txt', '# Shop\n- [Docs](https://shop.test/docs)\n');
    route(
      '/sitemap.xml',
      '<urlset><url><loc>http://shop.test/</loc></url></urlset>',
      'application/xml',
    );
    route(
      '/openapi.json',
      JSON.stringify({ openapi: '3.1.0', security: [], paths: { '/a': { get: {} } } }),
      'application/json',
    );
    route('/.well-known/mcp.json', JSON.stringify({ name: 'x', url: 'u' }), 'application/json');
    const rich = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(rich.aiReadiness!.score).toBeGreaterThan(poor.aiReadiness!.score);
    expect(rich.summary).toEqual(poor.summary);
    expect(rich.findings.map((f) => f.title)).toEqual(poor.findings.map((f) => f.title));
  });
});

describe('robots.txt gate comes before every AI-readiness fetch', () => {
  let server: http.Server;
  let port: number;
  const hits: string[] = [];

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      hits.push(req.url ?? '');
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(req.url === '/robots.txt' ? 'User-agent: *\nDisallow: /\n' : '# x\n');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => server.close());

  it('a robots-disallowed site is refused after fetching only /robots.txt', async () => {
    vi.resetModules();
    vi.doUnmock('../lib/scanner/fetcher');
    vi.doUnmock('../lib/scanner/ssrf');
    vi.doMock('../lib/scanner/ssrf', async (importOriginal) => {
      const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
      return {
        ...actual,
        validateScanTarget: async (raw: string) => new URL(raw),
        assertPublicHttpUrl: (raw: string) => new URL(raw),
        resolvePublicAddresses: async () => [{ address: '127.0.0.1', family: 4 }],
      };
    });
    const { runExposureScan: run } = await import('../lib/scanner/engine');
    const { clearRobotsCache } = await import('../lib/scanner/fetcher');
    clearRobotsCache();
    hits.length = 0;
    await expect(run(`http://127.0.0.1:${port}/`, { mode: 'quick' })).rejects.toThrow(
      /Disallowed by robots\.txt/,
    );
    expect(hits).toEqual(['/robots.txt']);
  });
});

describe('meta.probesFetched', () => {
  it('counts the AI probes separately from pagesFetched', async () => {
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.meta.probesFetched).toBe(4);
    expect(report.meta.pagesFetched).toBe(4); // page + 3 exposed-file probes
  });
});
