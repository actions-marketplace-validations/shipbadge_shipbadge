import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

// The SSRF guard says "this hostname resolves to 127.0.0.1 and that is fine" (pretend it is a public
// address). The hostname itself has no DNS record, so the only way the request can succeed is if the
// fetcher connects to the address the guard validated and never resolves the name a second time.
const lookups: string[] = [];
vi.mock('../lib/scanner/ssrf', () => {
  class SsrfBlockedError extends Error {}
  return {
    SsrfBlockedError,
    assertPublicHttpUrl: (raw: string) => new URL(raw),
    resolvePublicAddresses: async (host: string) => {
      lookups.push(host);
      return [{ address: '127.0.0.1', family: 4 }];
    },
  };
});

import { pinnedLookup, safeFetch } from '../lib/scanner/fetcher';

let server: http.Server;
let port: number;
let lastHost: string | undefined;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    lastHost = req.headers.host;
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('pinned-ok');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});

afterAll(() => {
  server.close();
});

describe('DNS rebinding: the validated IP is pinned', () => {
  it('connects to the validated address even though the hostname has no DNS record', async () => {
    const res = await safeFetch(`http://rebind-victim.invalid:${port}/`, {
      timeoutMs: 5000,
      maxBytes: 1000,
      maxRedirects: 0,
      userAgent: 'DeploylensBot/1.0',
    });
    expect(res.bodyText).toBe('pinned-ok');
    expect(lastHost).toBe(`rebind-victim.invalid:${port}`); // the Host header keeps the original name
    expect(lookups).toContain('rebind-victim.invalid');
  });

  it('the pinned lookup answers only with the validated addresses (all and single form)', async () => {
    const lookup = pinnedLookup([{ address: '203.0.113.9', family: 4 }]);
    const all = await new Promise((resolve) =>
      lookup('evil.test', { all: true }, (_e: unknown, a: unknown) => resolve(a)),
    );
    expect(all).toEqual([{ address: '203.0.113.9', family: 4 }]);
    const single = await new Promise((resolve) =>
      lookup('evil.test', {}, (_e: unknown, a: string, f: number) => resolve([a, f])),
    );
    expect(single).toEqual(['203.0.113.9', 4]);
  });
});
