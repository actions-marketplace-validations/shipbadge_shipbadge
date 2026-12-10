/** /api/scan refuses cross-site and non-JSON posts before anything else happens. */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { callScan, resetQuota, uniqueSite } from './helpers/scanRoute';

const m = vi.hoisted(() => ({ runScan: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: async (u: string) => new URL(u) };
});

const REPORT = { meta: { scanId: 's1' }, summary: { score: 90 }, findings: [], disclaimers: [] };

beforeEach(() => {
  resetQuota();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  m.runScan.mockReset().mockResolvedValue(REPORT);
});
afterEach(() => vi.restoreAllMocks());

describe('Origin', () => {
  it('a foreign Origin is 403 FORBIDDEN_ORIGIN and no scan runs', async () => {
    const r = await callScan(
      { url: uniqueSite() },
      { headers: { origin: 'https://evil.example' } },
    );
    expect(r.status).toBe(403);
    expect(r.body).toMatchObject({ success: false, code: 'FORBIDDEN_ORIGIN' });
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('a no-cors text/plain CSRF attempt is refused (the Origin check wins)', async () => {
    const r = await callScan(JSON.stringify({ url: uniqueSite() }), {
      raw: true,
      headers: { origin: 'https://evil.example', 'content-type': 'text/plain;charset=UTF-8' },
    });
    expect(r.status).toBe(403);
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('the site itself (SITE_URL, or the request host) and clients with no Origin work', async () => {
    expect(
      (await callScan({ url: uniqueSite() }, { headers: { origin: 'https://deploylens.app' } }))
        .status,
    ).toBe(200);
    expect(
      (await callScan({ url: uniqueSite() }, { headers: { origin: 'http://localhost' } })).status,
    ).toBe(200);
    expect((await callScan({ url: uniqueSite() })).status).toBe(200);
    const preview = await callScan(
      { url: uniqueSite() },
      {
        headers: {
          origin: 'https://preview-x.example.app',
          'x-forwarded-host': 'preview-x.example.app',
          'x-forwarded-proto': 'https',
        },
      },
    );
    expect(preview.status).toBe(200);
  });
});

describe('Content-Type', () => {
  it.each(['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x'])(
    '%s is 415 UNSUPPORTED_MEDIA_TYPE',
    async (type) => {
      const r = await callScan(JSON.stringify({ url: uniqueSite() }), {
        raw: true,
        headers: { 'content-type': type },
      });
      expect(r.status).toBe(415);
      expect(r.body.code).toBe('UNSUPPORTED_MEDIA_TYPE');
      expect(m.runScan).not.toHaveBeenCalled();
    },
  );

  it('a missing Content-Type is 415 and a charset on JSON is fine', async () => {
    const { POST } = await import('../app/api/scan/route');
    const none = await POST(
      new Request('http://localhost/api/scan', {
        method: 'POST',
        headers: { 'cloudfront-viewer-address': '198.51.100.5:1' },
        body: new Uint8Array(Buffer.from(JSON.stringify({ url: uniqueSite() }))),
      }),
    );
    expect(none.status).toBe(415);
    const ok = await callScan(
      { url: uniqueSite() },
      { headers: { 'content-type': 'application/json; charset=utf-8' } },
    );
    expect(ok.status).toBe(200);
  });
});
