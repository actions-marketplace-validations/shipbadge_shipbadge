import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

// Loopback target: let the guard accept it. Everything else (engine, fetcher, robots) is real.
vi.mock('../lib/scanner/ssrf', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/scanner/ssrf')>();
  return {
    ...actual,
    validateScanTarget: async (raw: string) => new URL(raw),
    assertPublicHttpUrl: (raw: string) => new URL(raw),
    resolvePublicAddresses: async () => [{ address: '127.0.0.1', family: 4 }],
  };
});

import { runExposureScan } from '../lib/scanner/engine';
import { clearRobotsCache } from '../lib/scanner/fetcher';

let server: http.Server;
let port: number;
const hits: { path: string; ua: string }[] = [];
let robotsTxt = '';

beforeAll(async () => {
  server = http.createServer((req, res) => {
    hits.push({ path: req.url ?? '', ua: String(req.headers['user-agent']) });
    if (req.url === '/robots.txt') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(robotsTxt);
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>hello</body></html>');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => {
  server.close();
});

describe('robots.txt is decided before any page request', () => {
  it('refuses a target that disallows DeploylensBot after fetching only /robots.txt', async () => {
    clearRobotsCache();
    hits.length = 0;
    robotsTxt = 'User-agent: deploylensbot\nDisallow: /\n';
    await expect(runExposureScan(`http://127.0.0.1:${port}/`, { mode: 'quick' })).rejects.toThrow(
      /Disallowed by robots\.txt/,
    );
    expect(hits.map((h) => h.path)).toEqual(['/robots.txt']);
    expect(hits[0].ua).toBe('DeploylensBot/1.0 (+https://deploylens.app/bot)');
  });

  it('scans normally when robots.txt allows us', async () => {
    clearRobotsCache();
    hits.length = 0;
    robotsTxt = 'User-agent: *\nDisallow: /private\n';
    const report = await runExposureScan(`http://127.0.0.1:${port}/`, { mode: 'quick' });
    expect(report.summary.score).toBeGreaterThan(0);
    expect(hits.some((h) => h.path === '/')).toBe(true);
  });
});
