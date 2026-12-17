import { expect, test } from '@playwright/test';

// A real MCP handshake against `next start`: initialize, the initialized notification, tools/list
// and explain_check. No scan runs (scan_site would need the database), so no quota is spent.
// The test sends the viewer-address header that CloudFront sets in production.
const headers = {
  'content-type': 'application/json',
  accept: 'application/json, text/event-stream',
  'cloudfront-viewer-address': '198.51.100.77:5000',
};

test.describe('MCP server', () => {
  test.skip(({ isMobile }) => isMobile === true, 'protocol test, once is enough');

  test('handshake, tools/list and explain_check', async ({ request }) => {
    const init = await request.post('/api/mcp', {
      headers,
      data: {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-06-18',
          capabilities: {},
          clientInfo: { name: 'e2e', version: '1' },
        },
      },
    });
    expect(init.status()).toBe(200);
    expect((await init.json()).result.serverInfo.name).toBe('shipbadge');

    const note = await request.post('/api/mcp', {
      headers,
      data: { jsonrpc: '2.0', method: 'notifications/initialized' },
    });
    expect(note.status()).toBe(202);

    const list = await request.post('/api/mcp', {
      headers,
      data: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    });
    const names = (await list.json()).result.tools.map((t: { name: string }) => t.name);
    expect(names.sort()).toEqual(['explain_check', 'scan_site']);

    const call = await request.post('/api/mcp', {
      headers,
      data: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'explain_check', arguments: { check: 'header.content-security-policy' } },
      },
    });
    const res = (await call.json()).result;
    expect(res.isError).toBe(false);
    expect(res.content[0].text).toContain('Looks for:');
  });

  test('GET is 405 and a malformed body is a JSON-RPC parse error', async ({ request }) => {
    expect((await request.get('/api/mcp')).status()).toBe(405);
    const bad = await request.post('/api/mcp', { headers, data: Buffer.from('{nope') });
    expect(bad.status()).toBe(400);
    expect((await bad.json()).error.code).toBe(-32700);
  });

  test('the manifest is served and declares no auth plus a rate limit', async ({ request }) => {
    const res = await request.get('/.well-known/mcp.json');
    expect(res.status()).toBe(200);
    const m = await res.json();
    expect(m.endpoint).toBe('https://shipbadge.com/api/mcp');
    expect(m.transport).toBe('streamable-http');
    expect(m.authentication.required).toBe(false);
    expect(m.rate_limited).toBe(true);
  });
});

test('the landing page shows the MCP config and the CLI one-liner', async ({ page }) => {
  await page.goto('/#agents');
  const section = page.locator('#agents');
  await expect(section).toContainText('claude mcp add --transport http shipbadge');
  await expect(section).toContainText('npx shipbadge https://staging.your-app.com');
  await expect(section).not.toContainText('not on npm');
});
