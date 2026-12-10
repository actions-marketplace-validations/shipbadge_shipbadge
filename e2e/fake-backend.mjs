// A stand-in for the Data API used by the e2e server: it answers only share_get, with one seeded
// shared report, so /r/{id} can be rendered by the real server code. It listens on 127.0.0.1 and
// holds nothing but the sample below.
import { createServer } from 'node:http';

const PORT = Number(process.env.E2E_BACKEND_PORT ?? 3101);
export const SEEDED_ID = process.env.E2E_SHARE_ID;

const report = {
  meta: {
    targetUrl: 'https://shared-example.test/',
    scannedUrl: 'https://shared-example.test/landing?sid=sessionvalue',
    mode: 'quick',
    startedAt: '2026-12-09T10:00:00.000Z',
    completedAt: '2026-12-09T10:00:04.000Z',
    pagesFetched: 3,
    durationMs: 4000,
  },
  summary: { critical: 1, high: 1, medium: 1, low: 0, info: 0, score: 72 },
  findings: [
    {
      id: 'f0',
      severity: 'critical',
      category: 'secret',
      title: 'Likely API key in client bundle',
      description: 'A key-shaped value is assigned to an API key field in a script.',
      evidence: 'Redacted preview: zzzz…yyyy (assigned to api key)',
      location: 'https://shared-example.test/static/app-bundle.js?v=sessionvalue',
      remediation: 'Move the key to a server-side environment variable.',
    },
    {
      id: 'f1',
      severity: 'high',
      category: 'headers',
      title: 'Missing Content-Security-Policy',
      description: 'The page sends no Content-Security-Policy header.',
      evidence: 'No Content-Security-Policy header in the response.',
      remediation: 'Add a Content-Security-Policy header that limits where scripts can load from.',
    },
    {
      id: 'f2',
      severity: 'medium',
      category: 'misconfig',
      title: 'Cookie without Secure flag',
      description: 'A session-like cookie is sent without the Secure attribute.',
      evidence: 'Set-Cookie: session=[redacted]; Path=/',
      remediation: 'Set the Secure, HttpOnly and SameSite attributes on the cookie.',
    },
  ],
  disclaimers: ['Passive checks only; this is not a penetration test.'],
  aiReadiness: {
    score: 64,
    bots: {},
    checks: [
      { id: 'llms', label: 'llms.txt', status: 'fail', detail: 'Add a /llms.txt file.' },
      { id: 'sitemap', label: 'sitemap.xml', status: 'pass', detail: 'Found.' },
    ],
  },
};

createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    if (req.url?.endsWith('/rest/rpc/share_get') && req.method === 'POST') {
      let id = '';
      try {
        id = JSON.parse(Buffer.concat(chunks).toString('utf8')).p_id;
      } catch {
        /* not JSON */
      }
      const now = Date.now();
      res.end(
        JSON.stringify(
          id === SEEDED_ID
            ? {
                host: 'shared-example.test',
                created_at: new Date(now - 3600_000).toISOString(),
                expires_at: new Date(now + 29 * 86400_000).toISOString(),
                report,
              }
            : null,
        ),
      );
      return;
    }
    if (req.url?.endsWith('/health')) {
      res.end('{"status":"ok"}');
      return;
    }
    res.statusCode = 404;
    res.end('{"message":"not found"}');
  });
}).listen(PORT, '127.0.0.1');
