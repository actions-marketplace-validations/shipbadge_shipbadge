// A tiny local stand-in for the Deploylens API, used by the action self-test (no live scans).
// Usage: node scripts/mock-scan-server.mjs <port> <ok|findings|ratelimit>
import http from 'node:http';

const [port = '8787', mode = 'ok'] = process.argv.slice(2);

const report = (findings) => ({
  meta: { scanId: 'mock', targetUrl: 'https://mock.test/', mode: 'quick' },
  summary: {
    critical: 0,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: 0,
    info: 0,
    score: findings.length ? 70 : 96,
  },
  findings,
  disclaimers: [],
  aiReadiness: { score: 88, checks: [] },
});

const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/api/scan') {
    req.resume();
    req.on('end', () => {
      res.setHeader('content-type', 'application/json');
      if (mode === 'ratelimit') {
        res.statusCode = 429;
        res.setHeader('retry-after', '3600');
        res.end(
          JSON.stringify({
            success: false,
            error: 'Free scan limit reached.',
            code: 'RATE_LIMITED',
          }),
        );
        return;
      }
      const findings =
        mode === 'findings'
          ? [
              {
                id: '1',
                severity: 'high',
                title: 'Missing CSP | header',
                remediation: 'Add a CSP.',
              },
            ]
          : [];
      res.end(JSON.stringify({ success: true, report: report(findings) }));
    });
    return;
  }
  res.statusCode = 404;
  res.end();
});
server.listen(Number(port), '127.0.0.1', () => console.log(`mock api on ${port} (${mode})`));
