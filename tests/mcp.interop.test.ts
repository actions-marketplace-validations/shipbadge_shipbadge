/** A real MCP client (the official SDK) talks to the route over HTTP: initialize, list, call. */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { analyzeAgentManifest } from '../lib/scanner/rules/aiReadiness';
import manifest from '../public/.well-known/mcp.json';

let server: http.Server;
let url: URL;

beforeAll(async () => {
  vi.spyOn(console, 'log').mockImplementation(() => {});
  const { POST, GET, DELETE } = await import('../app/api/mcp/route');
  server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v);
    headers.set('cloudfront-viewer-address', '198.51.100.9:4000');
    const body = req.method === 'POST' ? Buffer.concat(chunks) : undefined;
    const request = new Request(`http://127.0.0.1${req.url}`, {
      method: req.method,
      headers,
      body,
    });
    const out = await (req.method === 'POST'
      ? POST(request)
      : req.method === 'GET'
        ? GET()
        : DELETE());
    res.writeHead(out.status, Object.fromEntries(out.headers));
    res.end(Buffer.from(await out.arrayBuffer()));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  url = new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/api/mcp`);
});
afterAll(() => {
  server.close();
  vi.restoreAllMocks();
});

describe('MCP client handshake', () => {
  it('connects, lists the tools and calls explain_check', async () => {
    const client = new Client({ name: 'interop-test', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(url));
    expect(client.getServerVersion()?.name).toBe('deploylens');
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['explain_check', 'scan_site']);
    const res = await client.callTool({
      name: 'explain_check',
      arguments: { check: 'tls.pq' },
    });
    expect(res.isError).toBeFalsy();
    expect(JSON.stringify(res.content)).toMatch(/post-quantum|quantum/i);
    await client.close();
  });
});

describe('/.well-known/mcp.json', () => {
  it('is a valid manifest that declares no auth is required and passes check 7', () => {
    const a = analyzeAgentManifest(manifest);
    expect(a.valid).toBe(true);
    expect(a.toolCount).toBe(2);
    expect(a.authDeclared).toBe(true);
    expect(manifest.authentication.required).toBe(false);
    expect(manifest.rate_limited).toBe(true);
    expect(manifest.transport).toBe('streamable-http');
    expect(manifest.endpoint).toBe('https://deploylens.app/api/mcp');
  });
});
