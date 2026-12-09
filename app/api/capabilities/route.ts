import { SITE_URL } from '../../../lib/site';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export function GET() {
  return Response.json({
    name: 'Deploylens Exposure Scanner',
    version: '0.1.0-mvp',
    openapi: `${SITE_URL}/openapi.json`,
    pricing: {
      freeQuick: { endpoint: 'POST /api/scan', limit: '3 scans per day per IP' },
    },
    safety: {
      ssrfProtection: true,
      robotsRespect: true,
      maxPagesQuick: 5,
      secretsStored: 'redacted previews only',
    },
    checks: {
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
  });
}
