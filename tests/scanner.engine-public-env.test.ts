import { describe, it, expect, vi, beforeEach } from 'vitest';
import { FAKE } from './helpers/secretFixtures.js';

type Route = { status?: number; body: string; contentType?: string };
const h = vi.hoisted(() => ({ routes: new Map<string, Route>(), calls: [] as string[] }));

vi.mock('../lib/scanner/ssrf', () => {
  class SsrfBlockedError extends Error {}
  return {
    SsrfBlockedError,
    validateScanTarget: async (raw: string) => new URL(raw),
    assertPublicHttpUrl: (raw: string) => new URL(raw),
    resolveAndAssertPublic: async () => undefined,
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
import { scoreFromFindings } from '../lib/scanner/scoring';

const ORIGIN = 'http://shop.test';
const RULE = 'secret.public_env_name';
const page = (data: unknown, scripts: string[] = []) =>
  `<!doctype html><html><head>${scripts.map((s) => `<script src="${s}"></script>`).join('')}</head><body><script id="__NEXT_DATA__" type="application/json">${JSON.stringify(data)}</script></body></html>`;
const route = (path: string, body: string, contentType = 'text/html') =>
  h.routes.set(`${ORIGIN}${path}`, { status: 200, body, contentType });

beforeEach(() => {
  h.routes.clear();
  h.calls.length = 0;
});

describe('public env names in the page payload (engine)', () => {
  it('reports a secret-named public variable once, redacted, high, with no extra request', async () => {
    const value = `${FAKE.dbPassword}Zq81`;
    route('/', page({ props: { env: { NEXT_PUBLIC_API_SECRET: value } } }));
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    const hits = report.findings.filter((f) => f.ruleId === RULE);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ severity: 'high', category: 'secret', location: `${ORIGIN}/` });
    expect(hits[0].evidence).toContain('NEXT_PUBLIC_API_SECRET');
    expect(JSON.stringify(report)).not.toContain(value);

    // the same page without the secret asks for exactly the same URLs
    const withSecret = [...h.calls];
    h.calls.length = 0;
    route('/', page({ props: { env: { NEXT_PUBLIC_API_SECRET: 'true' } } }));
    await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(withSecret).toEqual(h.calls);
  });

  it('costs the same as other high findings', async () => {
    route('/', page({ NEXT_PUBLIC_API_SECRET: FAKE.genericKey }));
    const withIt = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    h.routes.clear();
    route('/', page({ NEXT_PUBLIC_API_SECRET: 'true' }));
    const without = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    const hit = withIt.findings.filter((f) => f.ruleId === RULE);
    expect(hit).toHaveLength(1);
    expect(without.summary.score - withIt.summary.score).toBe(15);
    expect(scoreFromFindings(hit)).toBe(85);
  });

  it('does not report a value a secret rule already reported in a script', async () => {
    route('/', page({ NEXT_PUBLIC_OPENAI_API_KEY: FAKE.openaiProject }, ['/app.js']));
    route('/app.js', `var k="${FAKE.openaiProject}";`, 'application/javascript');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
    expect(report.findings.some((f) => f.title === 'OpenAI API Key')).toBe(true);
  });

  it('does not report a value the generic key rule already reported in the same page', async () => {
    route('/', page({ NEXT_PUBLIC_OPENAI_API_KEY: FAKE.genericKey }));
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.findings.filter((f) => f.ruleId === RULE)).toEqual([]);
    expect(report.findings.filter((f) => f.category === 'secret')).toHaveLength(1);
  });
});
