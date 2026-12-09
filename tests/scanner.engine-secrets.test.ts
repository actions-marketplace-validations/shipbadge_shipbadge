import { describe, it, expect, vi, beforeEach } from 'vitest';
import { FAKE, fakeJwt } from './helpers/secretFixtures.js';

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

import { runExposureScan, MAX_JS_LINKED_SOURCE_MAPS } from '../lib/scanner/engine';

const ORIGIN = 'http://shop.test';
const html = (scripts: string[], extra = '') =>
  `<!doctype html><html><head>${scripts.map((s) => `<script src="${s}"></script>`).join('')}</head><body>${extra}</body></html>`;
const route = (path: string, body: string, status = 200, contentType = 'text/plain') =>
  h.routes.set(`${ORIGIN}${path}`, { status, body, contentType });
const sourceMap = (sourcesContent: string[] = []) =>
  JSON.stringify({
    version: 3,
    file: 'app.js',
    sources: sourcesContent.map((_, i) => `src/f${i}.ts`),
    sourcesContent,
    names: [],
    mappings: 'AAAA',
  });
const mapFetches = () => h.calls.filter((u) => u.endsWith('.map'));

beforeEach(() => {
  h.routes.clear();
  h.calls.length = 0;
});

describe('probe bodies: secrets reported, never leaked', () => {
  it('reports an exposed /.env with redacted previews and a described (not copied) evidence', async () => {
    route('/', html([]));
    route(
      '/.env',
      [
        'NODE_ENV=production',
        `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecret}`,
        `STRIPE_SECRET_KEY=${FAKE.stripeLive}`,
        `OPENAI_API_KEY=${FAKE.openaiProject}`,
        `DATABASE_URL=postgres://app:${FAKE.dbPassword}@db.internal/prod`,
        `SUPABASE_SERVICE_ROLE_KEY=${fakeJwt('service_role')}`,
      ].join('\n'),
    );
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    const dump = JSON.stringify(report);
    for (const s of [
      FAKE.awsSecret,
      FAKE.stripeLive,
      FAKE.openaiProject,
      FAKE.dbPassword,
      fakeJwt('service_role'),
    ]) {
      expect(dump).not.toContain(s);
    }
    const env = report.findings.find((f) => f.title === 'Environment file exposed');
    expect(env).toBeDefined();
    expect(env!.evidence).toContain('values hidden');
    const secretTitles = report.findings.filter((f) => f.category === 'secret').map((f) => f.title);
    expect(secretTitles).toEqual(
      expect.arrayContaining([
        'Stripe Live Secret Key',
        'OpenAI API Key',
        'Supabase service_role JWT',
      ]),
    );
    for (const f of report.findings.filter((x) => x.category === 'secret')) {
      expect(f.location).toBe(`${ORIGIN}/.env`);
      expect(f.evidence).toMatch(/^Redacted preview: /);
    }
  });

  it('also scans deep-mode probe bodies', async () => {
    route('/', html([]));
    route(
      '/config.json',
      JSON.stringify({ apiKey: FAKE.genericKey, stripe: FAKE.stripeLive }),
      200,
      'application/json',
    );
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(report.findings.some((f) => f.title === 'Config file exposed')).toBe(true);
    expect(
      report.findings.some(
        (f) => f.title === 'Stripe Live Secret Key' && f.location === `${ORIGIN}/config.json`,
      ),
    ).toBe(true);
    const dump = JSON.stringify(report);
    expect(dump).not.toContain(FAKE.stripeLive);
    expect(dump).not.toContain(FAKE.genericKey);
  });

  it('does not re-report the page secrets when an SPA serves index.html for /.env', async () => {
    const page = html([], `<script>window.k="${FAKE.stripeLive}"</script>`);
    route('/', page);
    route('/.env', page, 200, 'text/html');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.findings.filter((f) => f.title === 'Stripe Live Secret Key')).toHaveLength(1);
    expect(report.findings.some((f) => f.title === 'Environment file exposed')).toBe(false);
  });
});

describe('public-by-design keys do not score high', () => {
  it('reports Firebase, Stripe publishable and Supabase anon keys as info at most', async () => {
    const anon = fakeJwt('anon');
    route(
      '/',
      html(
        [],
        `<script>
          var firebaseConfig = { apiKey: "${FAKE.firebaseWebKey}", projectId: "demo-app" };
          const SUPABASE_URL = "https://abcdefghij.supabase.co";
          const SUPABASE_ANON_KEY = "${anon}";
          Stripe("${FAKE.stripePublishable}"); var cfg = { apiKey: "${FAKE.stripePublishable}" };
        </script>`,
      ),
    );
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.findings.filter((f) => f.category === 'secret')).toEqual([]);
    expect(report.summary.critical).toBe(0);
    expect(
      report.findings
        .filter((f) => f.severity === 'high' || f.severity === 'critical')
        .map((f) => f.title),
    ).not.toEqual(expect.arrayContaining(['Hardcoded API key assignment']));
    const titles = report.findings.map((f) => f.title);
    expect(titles).toContain('Supabase anon key in client bundle');
    expect(titles).toContain('Firebase web API key in client');
    expect(JSON.stringify(report)).not.toContain(anon);
  });

  it('still flags a service_role key sitting next to an anon key', async () => {
    route(
      '/',
      html(
        [],
        `<script>const a="${fakeJwt('anon')}", b="${fakeJwt('service_role', 'zzzzzzzzzzzzzzzzzzzz')}"</script>`,
      ),
    );
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(report.findings.filter((f) => f.title === 'Supabase service_role JWT')).toHaveLength(1);
    expect(report.summary.critical).toBe(1);
  });
});

describe('deep mode: source maps linked from JS', () => {
  it('fetches the map named by a JS sourceMappingURL comment, flags it and scans it', async () => {
    route('/', html(['/app.js']));
    route(
      '/app.js',
      `!function(){}();\n//# sourceMappingURL=app.js.map`,
      200,
      'application/javascript',
    );
    route('/app.js.map', sourceMap([`const k="${FAKE.stripeLive}"`]), 200, 'application/json');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(mapFetches()).toEqual([`${ORIGIN}/app.js.map`]);
    const mapFinding = report.findings.find((f) => f.title === 'Source map publicly accessible');
    expect(mapFinding).toBeDefined();
    expect(mapFinding!.location).toBe(`${ORIGIN}/app.js.map`);
    expect(mapFinding!.evidence).not.toContain('const k');
    expect(
      report.findings.some(
        (f) => f.title === 'Stripe Live Secret Key' && f.location === `${ORIGIN}/app.js.map`,
      ),
    ).toBe(true);
    expect(JSON.stringify(report)).not.toContain(FAKE.stripeLive);
  });

  it('resolves a relative and a /*# */ style map reference against the script URL', async () => {
    route('/', html(['/static/js/main.js']));
    route(
      '/static/js/main.js',
      `x();\n/*# sourceMappingURL=../maps/main.js.map */`,
      200,
      'application/javascript',
    );
    route('/static/maps/main.js.map', sourceMap(['a']), 200, 'application/json');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(mapFetches()).toEqual([`${ORIGIN}/static/maps/main.js.map`]);
    expect(report.findings.some((f) => f.title === 'Source map publicly accessible')).toBe(true);
  });

  it('tries <file>.map when the comment is missing (bundle larger than the byte cap)', async () => {
    route('/', html(['/big.js']));
    route('/big.js', 'var a=1;'.repeat(100), 200, 'application/javascript');
    route('/big.js.map', sourceMap(['a']), 200, 'application/json');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(mapFetches()).toEqual([`${ORIGIN}/big.js.map`]);
    expect(report.findings.some((f) => f.title === 'Source map publicly accessible')).toBe(true);
  });

  it('does not probe JS-linked maps in quick mode', async () => {
    route('/', html(['/app.js']));
    route('/app.js', `x();\n//# sourceMappingURL=app.js.map`, 200, 'application/javascript');
    route('/app.js.map', sourceMap(['a']), 200, 'application/json');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'quick' });
    expect(mapFetches()).toEqual([]);
    expect(report.findings.some((f) => f.title === 'Source map publicly accessible')).toBe(false);
  });

  it('ignores data: URL maps', async () => {
    route('/', html(['/app.js']));
    route(
      '/app.js',
      `x();\n//# sourceMappingURL=data:application/json;base64,e30=`,
      200,
      'application/javascript',
    );
    await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(mapFetches().filter((u) => !u.endsWith('/app.js.map'))).toEqual([]);
  });

  it('does not report a 404 page, an HTML page or non-map JSON as a source map', async () => {
    route('/', html(['/a.js', '/b.js', '/c.js']));
    for (const f of ['a', 'b', 'c'])
      route(`/${f}.js`, `x();\n//# sourceMappingURL=${f}.js.map`, 200, 'application/javascript');
    route('/a.js.map', 'Not found', 404);
    route('/b.js.map', '<!doctype html><html><body>app shell</body></html>', 200, 'text/html');
    route('/c.js.map', JSON.stringify({ hello: 'world' }), 200, 'application/json');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(mapFetches()).toHaveLength(3);
    expect(report.findings.some((f) => f.title === 'Source map publicly accessible')).toBe(false);
  });

  it(`caps JS-linked map fetches at ${MAX_JS_LINKED_SOURCE_MAPS} and still runs the path probes`, async () => {
    const names = Array.from({ length: 8 }, (_, i) => `/s${i}.js`);
    route('/', html(names));
    for (const n of names) {
      route(n, `x();\n//# sourceMappingURL=${n.slice(1)}.map`, 200, 'application/javascript');
      route(`${n}.map`, sourceMap(['a']), 200, 'application/json');
    }
    route('/.env', 'FOO=bar123456');
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(mapFetches()).toHaveLength(MAX_JS_LINKED_SOURCE_MAPS);
    expect(report.findings.some((f) => f.title === 'Environment file exposed')).toBe(true);
  });

  it('keeps the default 12-page budget for deep scans, not counting the capped extra map fetches', async () => {
    route('/', html(Array.from({ length: 8 }, (_, i) => `/s${i}.js`)));
    const report = await runExposureScan(`${ORIGIN}/`, { mode: 'deep' });
    expect(report.meta.pagesFetched - mapFetches().length).toBeLessThanOrEqual(12);
    expect(mapFetches().length).toBeLessThanOrEqual(MAX_JS_LINKED_SOURCE_MAPS);
  });
});
