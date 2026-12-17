import type { ScanReport, TlsSummary } from '@/lib/ui/types';

const DAY_MS = 24 * 60 * 60 * 1000;

/** Mirrors a typical live result: TLS 1.3, short-lived ACME cert, PQ hybrid not tested. */
function buildMockTls(targetUrl: string, now: Date): TlsSummary | undefined {
  const u = new URL(targetUrl);
  if (u.protocol !== 'https:') return undefined;
  return {
    host: u.hostname,
    port: Number(u.port) || 443,
    version: 'TLSv1.3',
    pqHybrid: 'unknown',
    keyExchangeGroup: 'X25519',
    cert: {
      subject: `CN=${u.hostname}`,
      issuer: "C=US, O=Let's Encrypt, CN=E6",
      keyType: 'EC',
      keyBits: 256,
      curve: 'prime256v1',
      signatureAlgorithm: 'ecdsa-with-SHA384',
      notBefore: new Date(now.getTime() - 27 * DAY_MS).toISOString(),
      notAfter: new Date(now.getTime() + 63 * DAY_MS).toISOString(),
      daysUntilExpiry: 63,
      lifetimeDays: 90,
      maxLifetimeDays: 200,
      autoRenewSignal: true,
    },
  };
}

/** Deterministic mock report for local dev and PR screenshots (no live scan). */
export function buildMockScanReport(targetUrl: string): ScanReport {
  const now = new Date();
  const started = new Date(now.getTime() - 4200).toISOString();
  const completed = now.toISOString();
  const tls = buildMockTls(targetUrl, now);

  return {
    meta: {
      scanId: 'mock-scan-7d06-demo',
      targetUrl,
      mode: 'quick',
      startedAt: started,
      completedAt: completed,
      pagesFetched: 4,
      durationMs: 4200,
    },
    summary: {
      critical: 1,
      high: 2,
      medium: 1,
      low: 1,
      info: tls ? 2 : 1,
      score: tls ? 33 : 34, // The public identifier is neutral; the TLS note costs one point.
    },
    findings: [
      {
        id: 'f1',
        severity: 'critical',
        category: 'secret',
        title: 'Likely API key in client bundle',
        description:
          'A high-entropy secret pattern matching a cloud provider API key was found in a public JavaScript file.',
        evidence: '...sk-ant-api03-****…7Kq (redacted preview only)',
        location: `${targetUrl.replace(/\/$/, '')}/assets/index-a1b2c3.js`,
        remediation:
          'Move secrets to server-side environment variables. Rotate the exposed key immediately and audit access logs.',
      },
      {
        id: 'f2',
        severity: 'high',
        category: 'exposed_path',
        title: 'Environment file may be reachable',
        description:
          'A request to /.env returned HTTP 200 with keyword matches typical of env files.',
        evidence: 'HTTP 200 — body contains DATABASE_URL=postgres://****@…',
        location: `${targetUrl.replace(/\/$/, '')}/.env`,
        remediation:
          'Block `.env` at the web server or CDN. Never deploy env files to static hosting roots.',
      },
      {
        id: 'f3',
        severity: 'high',
        category: 'info_disclosure',
        title: 'Verbose health endpoint',
        description:
          'A /health response exposes internal dependency names or configuration details.',
        evidence: '{"ok":true,"dynamo":"connected","redis":"…"} (truncated)',
        location: `${targetUrl.replace(/\/$/, '')}/health`,
        remediation:
          'Return a minimal public health payload. Gate detailed diagnostics behind auth or a private token.',
      },
      {
        id: 'f4',
        severity: 'medium',
        category: 'headers',
        title: 'Missing Content-Security-Policy',
        description: 'No CSP header was observed on the main document response.',
        evidence: 'content-security-policy: (absent)',
        location: targetUrl,
        remediation:
          'Add a strict Content-Security-Policy suited to your framework. Use report-only mode first if needed.',
      },
      {
        id: 'f5',
        severity: 'low',
        category: 'cors',
        title: 'Permissive CORS on API route',
        description: 'Access-Control-Allow-Origin: * was seen on a JSON API response.',
        evidence: 'access-control-allow-origin: *',
        remediation:
          'Restrict CORS to known front-end origins. Wildcard CORS plus cookies or auth headers is especially risky.',
      },
      {
        id: 'f6',
        ruleId: 'secret.public_client_identifier',
        severity: 'info',
        category: 'misconfig',
        title: 'Supabase project URL in client',
        description:
          'A Supabase URL appears in page source (expected for many apps; verify RLS policies).',
        evidence: 'https://****.supabase.co (project ref redacted)',
        remediation:
          'Ensure Row Level Security is enabled on all tables and anon policies are least-privilege.',
      },
      ...(tls
        ? [
            {
              id: 'f7',
              severity: 'info' as const,
              category: 'tls' as const,
              title: 'Post-quantum key exchange support not tested',
              description:
                'The scanner could not confirm whether this host negotiates a hybrid post-quantum key exchange (e.g. X25519MLKEM768).',
              evidence: `${tls.version} · key exchange ${tls.keyExchangeGroup}`,
              location: `${tls.host}:${tls.port}`,
              remediation:
                'No action required. If your CDN or load balancer offers hybrid post-quantum TLS, consider enabling it.',
            },
          ]
        : []),
    ],
    tls,
    aiReadiness: {
      score: 70,
      bots: {
        GPTBot: 'blocked',
        'OAI-SearchBot': 'unspecified',
        ClaudeBot: 'unspecified',
        PerplexityBot: 'unspecified',
        'Google-Extended': 'unspecified',
        CCBot: 'unspecified',
        '*': 'allowed',
      },
      checks: [
        {
          id: 'crawler_policy',
          label: 'AI crawler policy',
          status: 'warn',
          detail:
            'No explicit policy for ClaudeBot, PerplexityBot, Google-Extended. Name every major AI bot so the choice is clear.',
          evidence:
            'GPTBot blocked, OAI-SearchBot unspecified, ClaudeBot unspecified, PerplexityBot unspecified, Google-Extended unspecified, CCBot unspecified',
        },
        {
          id: 'llms_txt',
          label: 'llms.txt',
          status: 'warn',
          detail:
            'No llms.txt found. A short markdown file at /llms.txt tells AI agents what your site is and where the docs are.',
          evidence: 'GET /llms.txt: HTTP 404',
        },
        {
          id: 'content_without_js',
          label: 'Content visible without JavaScript',
          status: 'pass',
          detail:
            'The home page has readable text in its HTML, so crawlers that do not run JavaScript can read it.',
          evidence: '412 visible words',
        },
        {
          id: 'sitemap',
          label: 'sitemap.xml',
          status: 'pass',
          detail: 'Valid sitemap with 18 URLs in the first 64 KB.',
          evidence: `${targetUrl.replace(/\/$/, '')}/sitemap.xml`,
        },
        {
          id: 'structured_data',
          label: 'Structured data and description',
          status: 'warn',
          detail: 'Missing: JSON-LD.',
          evidence: 'JSON-LD blocks: 0; description: yes; canonical: yes; og: og:title',
        },
        {
          id: 'api_schema',
          label: 'API schema exposure',
          status: 'n/a',
          detail: 'No public API schema found, so this does not apply.',
        },
        {
          id: 'agent_discovery',
          label: 'Agent discovery endpoints',
          status: 'n/a',
          detail: 'No agent discovery endpoints found, so this does not apply.',
        },
      ],
    },
    disclaimers: [
      'Passive scan only; not a penetration test or guarantee of security.',
      'Secrets are reported with redacted previews only; plaintext secrets are not stored.',
      'Verify findings before remediation; some patterns may be test fixtures.',
      'Demo data: this is a sample report with made-up findings, not a scan of this site.',
    ],
  };
}
