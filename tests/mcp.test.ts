/** The remote MCP server: protocol handling, both tools, error mapping and the size and burst caps. */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { freshIp, resetQuota, uniqueSite } from './helpers/scanRoute';

const m = vi.hoisted(() => ({ runScan: vi.fn(), validate: vi.fn() }));
vi.mock('../lib/scanner/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/engine')>();
  return { ...actual, runExposureScan: (...a: unknown[]) => m.runScan(...a) };
});
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return { ...actual, validateScanTarget: (...a: unknown[]) => m.validate(...a) };
});

const REPORT = {
  meta: { scanId: 's1', targetUrl: 'https://x.test/', mode: 'quick' },
  summary: { critical: 0, high: 1, medium: 1, low: 0, info: 1, score: 77 },
  findings: [
    { id: 'a', severity: 'info', title: 'Note', remediation: 'n/a' },
    { id: 'b', severity: 'medium', title: 'Cookie without Secure', remediation: 'Add Secure.' },
    { id: 'c', severity: 'high', title: 'Missing CSP', remediation: 'Add a CSP header.' },
  ],
  disclaimers: [],
  aiReadiness: { score: 64, checks: [] },
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test helper: arbitrary JSON
type Json = any;

beforeEach(() => {
  resetQuota();
  vi.spyOn(console, 'log').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.spyOn(console, 'error').mockImplementation(() => {});
  m.validate.mockReset().mockImplementation(async (u: string) => new URL(u));
  m.runScan.mockReset().mockResolvedValue(REPORT);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

async function rpc(
  payload: unknown,
  opts: { raw?: boolean; viewer?: string; headers?: Record<string, string> } = {},
) {
  const { POST } = await import('../app/api/mcp/route');
  const res = await POST(
    new Request('http://localhost/api/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'cloudfront-viewer-address': opts.viewer ?? freshIp(),
        ...opts.headers,
      },
      body: opts.raw ? String(payload) : JSON.stringify(payload),
    }),
  );
  const text = await res.text();
  let body: Json = null;
  try {
    body = JSON.parse(text);
  } catch {
    /* empty body */
  }
  return { status: res.status, body, text, headers: res.headers };
}

const call = (name: string, args: unknown, id = 1) => ({
  jsonrpc: '2.0',
  id,
  method: 'tools/call',
  params: { name, arguments: args },
});

describe('lifecycle', () => {
  it('initialize returns server info, tools capability and the negotiated version', async () => {
    const r = await rpc({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-06-18',
        capabilities: {},
        clientInfo: { name: 't', version: '1' },
      },
    });
    expect(r.status).toBe(200);
    expect(r.body.id).toBe(1);
    expect(r.body.result.protocolVersion).toBe('2025-06-18');
    expect(r.body.result.serverInfo).toMatchObject({
      name: 'deploylens',
      version: expect.any(String),
    });
    expect(r.body.result.capabilities.tools).toBeDefined();
  });

  it('an unknown protocol version gets the newest supported one', async () => {
    const r = await rpc({
      jsonrpc: '2.0',
      id: 'a',
      method: 'initialize',
      params: { protocolVersion: '1999-01-01' },
    });
    expect(r.body.id).toBe('a');
    expect(r.body.result.protocolVersion).toBe('2025-11-25');
  });

  it('a notification gets 202 and no body', async () => {
    const r = await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
    expect(r.status).toBe(202);
    expect(r.text).toBe('');
  });

  it('ping returns an empty result', async () => {
    const r = await rpc({ jsonrpc: '2.0', id: 7, method: 'ping' });
    expect(r.body).toEqual({ jsonrpc: '2.0', id: 7, result: {} });
  });

  it('tools/list lists scan_site and explain_check with input schemas', async () => {
    const r = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const tools = r.body.result.tools as { name: string; inputSchema: { required: string[] } }[];
    expect(tools.map((t) => t.name).sort()).toEqual(['explain_check', 'scan_site']);
    expect(tools.find((t) => t.name === 'scan_site')!.inputSchema.required).toEqual(['url']);
  });

  it('an unknown method is -32601 and an unknown tool -32602', async () => {
    expect((await rpc({ jsonrpc: '2.0', id: 3, method: 'nope' })).body.error.code).toBe(-32601);
    expect((await rpc(call('nope', {}))).body.error.code).toBe(-32602);
  });

  it('a batch answers each request and skips notifications', async () => {
    const r = await rpc([
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    ]);
    expect(r.body).toHaveLength(2);
  });

  it('GET and DELETE are 405 with Allow: POST', async () => {
    const { GET, DELETE } = await import('../app/api/mcp/route');
    for (const h of [GET, DELETE]) {
      const res = h();
      expect(res.status).toBe(405);
      expect(res.headers.get('allow')).toBe('POST');
    }
  });
});

describe('malformed and oversized input', () => {
  it('invalid JSON is -32700 with HTTP 400', async () => {
    const r = await rpc('{not json', { raw: true });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe(-32700);
    expect(r.body.id).toBeNull();
  });

  it.each([
    ['not an object', '"hello"'],
    ['no jsonrpc version', '{"id":1,"method":"ping"}'],
    ['wrong jsonrpc version', '{"jsonrpc":"1.0","id":1,"method":"ping"}'],
    ['method is not a string', '{"jsonrpc":"2.0","id":1,"method":5}'],
    ['empty batch', '[]'],
  ])('%s is -32600 with HTTP 400', async (_n, raw) => {
    const r = await rpc(raw, { raw: true });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe(-32600);
  });

  it('a declared oversized body is 413 and never parsed', async () => {
    const r = await rpc('{}', { raw: true, headers: { 'content-length': '999999' } });
    expect(r.status).toBe(413);
  });

  it('a streamed oversized body (no usable Content-Length) is 413', async () => {
    const big = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'ping',
      params: { pad: 'x'.repeat(20_000) },
    });
    const r = await rpc(big, { raw: true, headers: { 'content-length': '10' } });
    expect(r.status).toBe(413);
  });
});

describe('explain_check', () => {
  it('explains a check by id without any scan', async () => {
    const r = await rpc(call('explain_check', { check: 'header.content-security-policy' }));
    const res = r.body.result;
    expect(res.isError).toBe(false);
    expect(res.content[0].text).toMatch(/Looks for:/);
    expect(res.content[0].text).toContain('/methodology');
    expect(res.structuredContent.checks[0].id).toBe('header.content-security-policy');
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('matches part of a name', async () => {
    const r = await rpc(call('explain_check', { check: 'cookie' }));
    expect(r.body.result.isError).toBe(false);
  });

  it('an unknown check is a tool error that lists the known ids', async () => {
    const r = await rpc(call('explain_check', { check: 'zzz-no-such-check' }));
    expect(r.body.result.isError).toBe(true);
    expect(r.body.result.structuredContent.ids.length).toBeGreaterThan(10);
  });

  it('a missing argument is a tool error, not a crash', async () => {
    const r = await rpc(call('explain_check', {}));
    expect(r.body.result.isError).toBe(true);
  });
});

describe('scan_site', () => {
  it('returns a text summary and the report as structured content', async () => {
    const site = uniqueSite();
    const r = await rpc(call('scan_site', { url: `https://${site}/` }));
    const res = r.body.result;
    expect(res.isError).toBe(false);
    const text: string = res.content[0].text;
    expect(text).toContain('Security score: 77/100');
    expect(text).toContain('AI-ready score: 64/100');
    expect(text).toContain('/methodology');
    // Highest severity first, info left out, each with its fix.
    expect(text.indexOf('Missing CSP')).toBeLessThan(text.indexOf('Cookie without Secure'));
    expect(text).not.toContain('Note');
    expect(text).toContain('Fix: Add a CSP header.');
    expect(res.structuredContent.success).toBe(true);
    expect(res.structuredContent.report.summary.score).toBe(77);
    expect(m.runScan).toHaveBeenCalledTimes(1);
  });

  it('uses the same cache and quota as /api/scan: a repeat is served from cache', async () => {
    const site = uniqueSite();
    const viewer = freshIp();
    await rpc(call('scan_site', { url: `https://${site}/` }), { viewer });
    const again = await rpc(call('scan_site', { url: `https://${site}/` }), { viewer });
    expect(again.body.result.structuredContent.cached).toBe(true);
    expect(again.body.result.content[0].text).toContain('cached result');
    expect(m.runScan).toHaveBeenCalledTimes(1);
  });

  it('maps the daily limit to a friendly tool error with retry-after', async () => {
    const viewer = freshIp();
    vi.stubEnv('SCAN_DAILY_LIMIT', '1');
    await rpc(call('scan_site', { url: `https://${uniqueSite()}/` }), { viewer });
    const r = await rpc(call('scan_site', { url: `https://${uniqueSite()}/` }), { viewer });
    expect(r.status).toBe(200); // a tool error is a successful JSON-RPC response
    expect(r.body.result.isError).toBe(true);
    expect(r.body.result.content[0].text).toMatch(/limit reached/i);
    expect(r.body.result.structuredContent.error).toMatchObject({
      code: 'RATE_LIMITED',
      status: 429,
    });
  });

  it('maps a blocked target (private address) to a tool error and runs no scan', async () => {
    const r = await rpc(call('scan_site', { url: 'http://127.0.0.1/' }));
    expect(r.body.result.isError).toBe(true);
    expect(r.body.result.structuredContent.error.code).toBe('SSRF_BLOCKED');
    expect(r.body.result.content[0].text).toMatch(/blocked/i);
    expect(m.runScan).not.toHaveBeenCalled();
  });

  it('a missing or non-string url is a tool error', async () => {
    for (const args of [{}, { url: 5 }, { url: '  ' }]) {
      const r = await rpc(call('scan_site', args));
      expect(r.body.result.isError).toBe(true);
    }
  });

  it('an engine failure becomes a generic tool error without internals', async () => {
    m.runScan.mockRejectedValueOnce(new Error('secret internal detail'));
    const r = await rpc(call('scan_site', { url: `https://${uniqueSite()}/` }));
    expect(r.body.result.isError).toBe(true);
    expect(JSON.stringify(r.body)).not.toContain('secret internal detail');
  });
});

describe('burst limiter', () => {
  it('refuses a client that floods the endpoint, with Retry-After', async () => {
    const viewer = freshIp();
    vi.stubEnv('SCAN_BURST_MAX', '1');
    let last = { status: 200 } as Awaited<ReturnType<typeof rpc>>;
    for (let i = 0; i < 6; i++)
      last = await rpc({ jsonrpc: '2.0', id: i, method: 'ping' }, { viewer });
    expect(last.status).toBe(429);
    expect(last.headers.get('retry-after')).toBeTruthy();
  });

  it('a request with no client address is refused', async () => {
    const { POST } = await import('../app/api/mcp/route');
    const res = await POST(
      new Request('http://localhost/api/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      }),
    );
    expect(res.status).toBe(503);
  });
});
