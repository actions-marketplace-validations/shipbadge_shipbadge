import { ImageResponse } from 'next/og';
import { BRAND } from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';

// No dynamic input, so `next build` renders this once and serves it as a static /og.png.
export const dynamic = 'force-static';

export async function GET() {
  return new ImageResponse(
    <div
      style={{
        width: '100%',
        height: '100%',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        padding: '0 96px',
        background: SH.bg,
        backgroundImage: `radial-gradient(ellipse 70% 60% at 50% 0%, ${SH.mintDim}, transparent 70%)`,
        color: SH.text,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 28 }}>
        <svg width="120" height="120" viewBox="0 0 32 32">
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
        <div style={{ fontSize: 112, fontWeight: 800, letterSpacing: -4 }}>{BRAND.name}</div>
      </div>
      <div style={{ marginTop: 36, fontSize: 48, color: SH.muted, lineHeight: 1.2 }}>
        {BRAND.tagline}
      </div>
      <div style={{ marginTop: 48, fontSize: 30, color: SH.mint }}>{BRAND.domain}</div>
    </div>,
    { width: 1200, height: 630 },
  );
}
