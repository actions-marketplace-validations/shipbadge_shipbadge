import { ImageResponse } from 'next/og';
import { loadSharedReport } from '@/lib/server/sharedReport';
import { reportHost } from '@/lib/ui/exportReport';
import { gradeColor, scoreToGrade } from '@/lib/ui/grade';
import { BRAND } from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';

export const dynamic = 'force-dynamic';

/** A host is at most 253 characters; the card has room for about 40. */
const clipHost = (host: string) => (host.length > 40 ? `${host.slice(0, 39)}…` : host);

const Score: React.FC<{ label: string; value: number; color: string }> = ({
  label,
  value,
  color,
}) => (
  <div
    style={{
      display: 'flex',
      flexDirection: 'column',
      padding: '24px 40px',
      borderRadius: 24,
      border: `2px solid ${SH.line2}`,
      background: SH.surface,
    }}
  >
    <div style={{ fontSize: 28, color: SH.muted }}>{label}</div>
    <div style={{ display: 'flex', alignItems: 'baseline', fontSize: 96, fontWeight: 800, color }}>
      {value}
      <span style={{ fontSize: 36, color: SH.muted, marginLeft: 8 }}>/100</span>
    </div>
  </div>
);

/** 1200x630 card for one shared report: the host, both scores and the wordmark. */
export async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  // Cached by id alone: a query string would make every URL a new cache entry (and a new render).
  const url = new URL(request.url);
  if (url.search !== '') {
    return Response.redirect(`${url.origin}${url.pathname}`, 308);
  }
  const lookup = await loadSharedReport(id);
  if (lookup.state === 'missing') {
    return new Response('Not found', {
      status: 404,
      headers: { 'Cache-Control': 'public, max-age=300' },
    });
  }
  if (lookup.state === 'unavailable') {
    return new Response('Unavailable', { status: 503, headers: { 'Cache-Control': 'no-store' } });
  }
  const { report, expiresAt } = lookup;
  const host = clipHost(reportHost(report));
  // Never cached past the share's own expiry.
  const untilExpiry = Math.max(0, Math.floor((Date.parse(expiresAt) - Date.now()) / 1000));
  const cacheControl = `public, max-age=${Math.min(3600, untilExpiry)}, s-maxage=${Math.min(86_400, untilExpiry)}, stale-while-revalidate=0`;
  const grade = scoreToGrade(report.summary.score);

  return new ImageResponse(
    <div
      style={{
        width: '100%',
        height: '100%',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        padding: '64px 80px',
        background: SH.bg,
        backgroundImage: `radial-gradient(ellipse 70% 60% at 50% 0%, ${SH.mintDim}, transparent 70%)`,
        color: SH.text,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 20 }}>
        <svg width="64" height="64" viewBox="0 0 32 32">
          <circle cx="16" cy="16" r="12" fill="none" stroke={SH.mint} strokeWidth="3" />
          <path
            d="M9.5 14.2a7 7 0 0 1 5.2-5.1"
            fill="none"
            stroke={SH.mint2}
            strokeWidth="2"
            strokeLinecap="round"
          />
          <circle cx="16" cy="16" r="3" fill={SH.mint} />
        </svg>
        <div style={{ fontSize: 48, fontWeight: 800, letterSpacing: -2 }}>{BRAND.name}</div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ fontSize: 30, color: SH.muted }}>Exposure report for</div>
        <div
          style={{
            fontSize: host.length > 28 ? 60 : 88,
            fontWeight: 800,
            letterSpacing: -3,
            lineHeight: 1.05,
            wordBreak: 'break-all',
          }}
        >
          {host}
        </div>
      </div>
      <div style={{ display: 'flex', gap: 28 }}>
        <Score
          label={`Security score, grade ${grade}`}
          value={report.summary.score}
          color={gradeColor(grade)}
        />
        {report.aiReadiness && (
          <Score label="AI-ready score" value={report.aiReadiness.score} color={SH.mint} />
        )}
      </div>
    </div>,
    { width: 1200, height: 630, headers: { 'Cache-Control': cacheControl } },
  );
}
