import { renderBadgeSvg, escapeXml, badgeWidth, BADGE_HEIGHT } from '../../../lib/badge/svg';
import { verifyBadgeToken, type BadgeVerdict } from '../../../lib/server/badge';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * One handler for both badge URLs, because a folder cannot be named `[token].svg`:
 *   GET /badge/<token>.svg  the badge image
 *   GET /badge/<token>      a small verification page
 * Everything comes from the signed token: no database read, no scan data.
 */

const SVG_HEADERS = {
  'Content-Type': 'image/svg+xml; charset=utf-8',
  // next.config.ts applies its site-wide Content-Security-Policy to every path, /badge/* included,
  // and that header replaces any CSP set here. It is harmless for this response: the SVG has no
  // scripts or links, and 'nosniff' stops it being read as anything else.
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'X-Content-Type-Options': 'nosniff',
} as const;

const OK_CACHE = 'public, max-age=3600, s-maxage=3600';
const NEUTRAL_CACHE = 'public, max-age=300, s-maxage=300';

function svgResponse(verdict: BadgeVerdict): Response {
  const valid = verdict.ok;
  return new Response(
    renderBadgeSvg(
      valid ? { ai: verdict.claims.a, security: verdict.claims.s, host: verdict.claims.h } : null,
    ),
    { status: 200, headers: { ...SVG_HEADERS, 'Cache-Control': valid ? OK_CACHE : NEUTRAL_CACHE } },
  );
}

const PAGE_CSS = `
  :root { color-scheme: dark; }
  body { margin: 0; background: #070b12; color: #edf2f8; font: 16px/1.5 Inter, "Segoe UI", system-ui, sans-serif; }
  main { max-width: 560px; margin: 0 auto; padding: 40px 20px; }
  h1 { font-size: 24px; margin: 0 0 8px; letter-spacing: -0.02em; }
  p { margin: 0 0 12px; color: #8d99ae; font-size: 14px; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 20px 0; padding: 16px; background: #101828; border: 1px solid rgba(160,180,210,.22); border-radius: 14px; }
  dt { color: #8d99ae; font-size: 14px; }
  dd { margin: 0; font-weight: 700; word-break: break-all; }
  a.cta { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; min-width: 44px; padding: 0 20px; border-radius: 11px; background: #3ee0b0; color: #04120d; font-weight: 700; text-decoration: none; }
  a.cta:focus-visible { outline: 2px solid #edf2f8; outline-offset: 2px; }
  img { max-width: 100%; height: auto; }
`;

function page(body: string, title: string): Response {
  const html =
    `<!doctype html><html lang="en"><head><meta charset="utf-8"/>` +
    `<meta name="viewport" content="width=device-width, initial-scale=1"/>` +
    `<meta name="robots" content="noindex, nofollow"/>` +
    `<title>${escapeXml(title)}</title><style>${PAGE_CSS}</style></head>` +
    `<body><main>${body}</main></body></html>`;
  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=300, s-maxage=300',
      'X-Robots-Tag': 'noindex, nofollow',
    },
  });
}

const CTA = `<p><a class="cta" href="/scan">Scan your own site</a></p>`;

function verificationPage(token: string, verdict: BadgeVerdict): Response {
  if (!verdict.ok) {
    return page(
      `<h1>Badge not valid</h1><p>This Shipbadge badge is invalid or has expired. Badges last 30 days and are re-issued by a new scan.</p>${CTA}`,
      'Shipbadge badge',
    );
  }
  const { h, a, s, exp } = verdict.claims;
  const until = new Date(exp * 1000).toISOString().slice(0, 10);
  const img = `<img src="/badge/${escapeXml(token)}.svg" alt="Shipbadge agent-ready badge: AI ${a}, Security ${s}" width="${badgeWidth({ ai: a, security: s, host: h })}" height="${BADGE_HEIGHT}"/>`;
  return page(
    `<h1>Shipbadge agent-ready badge</h1>` +
      `<p>This site passed a Shipbadge scan with both scores at 80 or above.</p>` +
      `<p>${img}</p>` +
      `<dl><dt>Site</dt><dd>${escapeXml(h)}</dd>` +
      `<dt>AI-ready score</dt><dd>${a} / 100</dd>` +
      `<dt>Security score</dt><dd>${s} / 100</dd>` +
      `<dt>Valid until</dt><dd>${until}</dd></dl>` +
      `<p>Scores come from a passive scan and are not a guarantee of security.</p>${CTA}`,
    `Shipbadge badge for ${h}`,
  );
}

export async function GET(
  _request: Request,
  context: { params: Promise<{ token: string }> },
): Promise<Response> {
  const { token: raw } = await context.params;
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    /* keep the raw segment: it will fail verification */
  }
  const isSvg = decoded.endsWith('.svg');
  const token = isSvg ? decoded.slice(0, -4) : decoded;
  const verdict = verifyBadgeToken(token);
  return isSvg ? svgResponse(verdict) : verificationPage(token, verdict);
}
