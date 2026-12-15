/** A real MCP client (the official SDK) talks to the route over HTTP: initialize, list, call. */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, it, expect, beforeAll, beforeEach, afterAll, vi } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  Client as ModernClient,
  StreamableHTTPClientTransport as ModernTransport,
} from '@modelcontextprotocol/client';
import { analyzeAgentManifest } from '../lib/scanner/rules/aiReadiness';
import manifest from '../public/.well-known/mcp.json';
import catalog from '../public/.well-known/ai-catalog.json';

let server: http.Server;
let url: URL;
/** Every JSON-RPC method the server received, in order, so a test can see which era a client used. */
const seen: string[] = [];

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
    if (req.method === 'POST') {
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed && typeof parsed.method === 'string') seen.push(parsed.method);
      } catch {
        /* the server answers the parse error */
      }
    }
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
  beforeEach(() => {
    seen.length = 0;
  });

  it('the 1.x SDK client (2025 revisions): initialize, tools/list, explain_check', async () => {
    const client = new Client({ name: 'interop-test', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(url));
    expect(client.getServerVersion()?.name).toBe('shipbadge');
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['explain_check', 'scan_site']);
    const res = await client.callTool({ name: 'explain_check', arguments: { check: 'tls.pq' } });
    expect(res.isError).toBeFalsy();
    expect(JSON.stringify(res.content)).toMatch(/post-quantum|quantum/i);
    await client.close();
    expect(seen[0]).toBe('initialize');
  });

  it.each([
    ['auto', 'auto'],
    ['pin 2026-07-28', { pin: '2026-07-28' }],
  ] as const)(
    'the 2.x client in %s mode negotiates 2026-07-28 with server/discover, never initialize',
    async (_name, mode) => {
      const client = new ModernClient(
        { name: 'interop-modern', version: '1.0.0' },
        { versionNegotiation: { mode } },
      );
      await client.connect(new ModernTransport(url));
      expect(seen[0]).toBe('server/discover');
      expect(seen).not.toContain('initialize');
      const { tools } = await client.listTools();
      expect(tools.map((t) => t.name).sort()).toEqual(['explain_check', 'scan_site']);
      const res = await client.callTool({
        name: 'explain_check',
        arguments: { check: 'header.content-security-policy' },
      });
      expect(res.isError).toBeFalsy();
      expect(JSON.stringify(res.content)).toContain('Looks for');
      expect(seen).not.toContain('initialize');
      await client.close();
    },
  );

  it('the 2.x client in legacy mode still works through initialize', async () => {
    const client = new ModernClient(
      { name: 'interop-modern-legacy', version: '1.0.0' },
      { versionNegotiation: { mode: 'legacy' } },
    );
    await client.connect(new ModernTransport(url));
    expect(seen[0]).toBe('initialize');
    expect((await client.listTools()).tools).toHaveLength(2);
    await client.close();
  });
});

describe('Server Card and catalog', () => {
  it('the card is a valid SEP-2127 document served with the right type, CORS and an ETag', async () => {
    const { GET } = await import('../app/api/mcp/server-card/route');
    const res = GET(new Request('http://localhost/api/mcp/server-card'));
    expect(res.headers.get('content-type')).toBe('application/mcp-server-card+json');
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
    const etag = res.headers.get('etag')!;
    const card = await res.json();
    expect(card.name).toMatch(/^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/);
    // The name the server is listed under in the MCP registry.
    expect(card.name).toBe('com.shipbadge/shipbadge');
    expect(card).toMatchObject({
      $schema: 'https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json',
      remotes: [{ type: 'streamable-http', url: 'https://shipbadge.com/api/mcp' }],
    });
    expect(card.remotes[0].supportedProtocolVersions).toContain('2026-07-28');
    expect(card.tools).toBeUndefined();
    const again = GET(
      new Request('http://localhost/api/mcp/server-card', { headers: { 'if-none-match': etag } }),
    );
    expect(again.status).toBe(304);
  });

  it('the AI catalog links the card by its media type', () => {
    expect(catalog.entries[0]).toMatchObject({
      type: 'application/mcp-server-card+json',
      url: 'https://shipbadge.com/api/mcp/server-card',
    });
    expect(catalog.entries[0].identifier).toMatch(/^urn:air:/);
  });
});

describe('/.well-known/mcp.json', () => {
  it('is a valid manifest that declares no auth is required and passes check 7', () => {
    const a = analyzeAgentManifest(manifest);
    expect(a.valid).toBe(true);
    expect(a.toolCount).toBe(2);
    // Not real auth, but an explicit "public by design" declaration: pass, no finding.
    expect(a.authDeclared).toBe(false);
    expect(a.publicDeclared).toBe(true);
    expect(manifest.authentication.required).toBe(false);
    expect(manifest.rate_limited).toBe(true);
    expect(manifest.transport).toBe('streamable-http');
    expect(manifest.endpoint).toBe('https://shipbadge.com/api/mcp');
  });
});
