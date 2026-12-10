import { SITE_URL } from '../../../lib/site';
import { scanDailyLimitFromEnv } from '../../../lib/limits';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** Edge-cacheable for 5 minutes, then served stale while it refreshes; the route itself stays dynamic. */
const CACHE_CONTROL = 'public, s-maxage=300, stale-while-revalidate=86400';

export function GET() {
  const dailyScans = scanDailyLimitFromEnv();
  return Response.json(
    {
      name: 'Deploylens Exposure Scanner',
      version: '0.1.0-mvp',
      openapi: `${SITE_URL}/openapi.json`,
      methodology: `${SITE_URL}/methodology`,
      pricing: {
        freeQuick: {
          endpoint: 'POST /api/scan',
          limit: `${dailyScans} ${dailyScans === 1 ? 'scan' : 'scans'} per day per IP`,
          dailyScansPerIp: dailyScans,
        },
      },
      share: {
        endpoint: 'POST /api/share',
        optIn:
          'a report is public only after this call; links expire after 30 days and cannot be revoked by the creator',
        page: `${SITE_URL}/r/{id}`,
      },
      agents: {
        mcp: {
          endpoint: `${SITE_URL}/api/mcp`,
          transport: 'streamable-http',
          manifest: `${SITE_URL}/.well-known/mcp.json`,
          serverCard: `${SITE_URL}/api/mcp/server-card`,
          catalog: `${SITE_URL}/.well-known/ai-catalog.json`,
          protocolVersions: ['2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'],
          tools: ['scan_site', 'explain_check'],
          authentication: 'none',
          rateLimited: 'same per-IP limit as POST /api/scan',
        },
        cli: 'node bin/deploylens.mjs <url> [--json] [--fail-on high] from a clone of the repository (npm package coming soon)',
        githubAction: 'deploylens/deploylens@v1 (once the repository is public and tagged)',
      },
      safety: {
        ssrfProtection: true,
        robotsRespect: true,
        maxPagesQuick: 5,
        secretsStored: 'redacted previews only',
      },
      checks: {
        passiveWeb: {
          modes: ['quick'],
          extraRequestsQuick: 0,
          covers: [
            'cookie flags from Set-Cookie headers (names only): session-like cookies without Secure/HttpOnly/SameSite are medium, others low',
            'mixed content in the page HTML: http:// script, stylesheet or iframe and form actions are medium, images and media low',
            'Subresource Integrity on third-party scripts (low)',
            'email and DNS hygiene from DNS lookups only: DMARC missing or p=none (low), SPF missing when the domain has MX (low), CAA missing (info, no score cost)',
            'security.txt presence (deep scans only, info)',
          ],
        },
        aiReadiness: {
          modes: ['quick'],
          reportField: 'report.aiReadiness',
          scoreSeparateFromSecurity: true,
          extraRequestsQuick: 4,
          covers: [
            'AI crawler policy in robots.txt per bot: GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot and * (allowed, blocked or unspecified; blocking is never a failure)',
            'llms.txt present and valid (a medium security finding if it links private paths or contains token-like strings)',
            'content visible without JavaScript',
            'sitemap.xml (first 64 KB)',
            'structured data (JSON-LD), meta description, canonical and Open Graph tags',
            'public API schema (/openapi.json; a medium finding for admin or internal routes or unprotected writes)',
            'agent discovery files (/.well-known/mcp.json; deep scans also ai-plugin.json, agent.json and ai-catalog.json). A medium finding for tools advertised when the manifest says nothing about authentication; an explicit "public by design" declaration passes with a note',
          ],
          badge: {
            rule: 'issued when AI-ready and security scores are both at least 80, there is no critical or high finding, and the scan was of the home page over HTTPS with nothing skipped for time',
            field: 'badge',
            image: `${SITE_URL}/badge/{token}.svg`,
            page: `${SITE_URL}/badge/{token}`,
            validDays: 30,
          },
        },
        tls: {
          modes: ['quick'],
          reportField: 'report.tls',
          covers: [
            'negotiated TLS version (TLS 1.3 expected)',
            'hybrid post-quantum key exchange (X25519MLKEM768)',
            'certificate key vs NIST IR 8547 / NSA Dec 2026 PQ guidance',
            'certificate lifetime (CA/B Forum SC-081v3) and expiry',
            'CA chain vs Chrome distrust of ECDSA P-256 CA keys from Mar 15, 2027 (high only if the leaf outlives the cutoff, otherwise a low renewal note; report.tls.chain, chainComplete, chromeP256Distrust, leafOutlivesCutoff)',
          ],
        },
      },
    },
    // Read on every landing and scanner page load; the limit changes rarely.
    { headers: { 'Cache-Control': CACHE_CONTROL } },
  );
}
