import { ImageResponse } from 'next/og';
import { BRAND } from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';

// No dynamic input, so `next build` renders this once and serves it as a static /og.png.
export const dynamic = 'force-static';

const RING = 170;
const STROKE = 14;
const R = (RING - STROKE) / 2;
const CIRC = 2 * Math.PI * R;

/** A score ring drawn from a made-up example value. */
function Ring({ score, label, color }: { score: number; label: string; color: string }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
      <div style={{ position: 'relative', display: 'flex', width: RING, height: RING }}>
        <svg width={RING} height={RING} viewBox={`0 0 ${RING} ${RING}`}>
          <circle
            cx={RING / 2}
            cy={RING / 2}
            r={R}
            fill="none"
            stroke={SH.surface3}
            strokeWidth={STROKE}
          />
          <circle
            cx={RING / 2}
            cy={RING / 2}
            r={R}
            fill="none"
            stroke={color}
            strokeWidth={STROKE}
            strokeLinecap="round"
            strokeDasharray={`${(CIRC * score) / 100} ${CIRC}`}
            transform={`rotate(-90 ${RING / 2} ${RING / 2})`}
          />
        </svg>
        <div
          style={{
            position: 'absolute',
            top: 0,
            left: 0,
            width: RING,
            height: RING,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: 64,
            fontWeight: 800,
            color: SH.text,
          }}
        >
          {score}
        </div>
      </div>
      <div style={{ display: 'flex', fontSize: 28, fontWeight: 700, color: SH.text }}>{label}</div>
    </div>
  );
}

export async function GET() {
  return new ImageResponse(
    <div
      style={{
        width: '100%',
        height: '100%',
        display: 'flex',
        padding: 60,
        gap: 40,
        background: SH.bg,
        backgroundImage: `radial-gradient(ellipse 70% 60% at 30% 0%, ${SH.mintDim}, transparent 70%)`,
        color: SH.text,
      }}
    >
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          width: 540,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 18 }}>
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
          <div style={{ display: 'flex', fontSize: 48, fontWeight: 800, letterSpacing: -1 }}>
            {BRAND.name}
          </div>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
          <div
            style={{
              display: 'flex',
              fontSize: 58,
              fontWeight: 800,
              lineHeight: 1.1,
              letterSpacing: -1.5,
            }}
          >
            Is your AI-built app leaking secrets?
          </div>
          <div style={{ display: 'flex', fontSize: 28, lineHeight: 1.3, color: SH.muted }}>
            Free passive scan. Security and AI-ready scores, with a fix for each finding.
          </div>
        </div>
        <div style={{ display: 'flex', fontSize: 32, fontWeight: 700, color: SH.mint }}>
          {BRAND.domain}
        </div>
      </div>

      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          alignItems: 'center',
          gap: 28,
          width: 500,
          padding: 28,
          borderRadius: 28,
          background: SH.surface,
          border: `2px solid ${SH.line2}`,
        }}
      >
        <div
          style={{
            display: 'flex',
            fontSize: 22,
            fontWeight: 700,
            letterSpacing: 3,
            color: SH.muted,
          }}
        >
          EXAMPLE PREVIEW
        </div>
        <div style={{ display: 'flex', gap: 36 }}>
          <Ring score={97} label="Security" color={SH.mint} />
          <Ring score={92} label="AI-ready" color={SH.sky} />
        </div>
        <div
          style={{
            display: 'flex',
            borderRadius: 12,
            overflow: 'hidden',
            fontSize: 24,
            fontWeight: 700,
          }}
        >
          <div
            style={{
              display: 'flex',
              padding: '10px 16px',
              background: SH.surface3,
              color: SH.text,
            }}
          >
            agent-ready
          </div>
          <div
            style={{ display: 'flex', padding: '10px 16px', background: SH.mint, color: SH.onMint }}
          >
            AI 92 · Security 97
          </div>
        </div>
      </div>
    </div>,
    { width: 1200, height: 630 },
  );
}
