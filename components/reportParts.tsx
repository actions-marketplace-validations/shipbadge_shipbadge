'use client';

import React from 'react';
import { Box, Tooltip } from '@mui/material';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import type { Severity } from '@/lib/ui/types';
import { SH, TONES, type SiteTone } from '@/lib/ui/theme/tokens';
import { inlineCodeSx } from '@/lib/ui/theme/styles';

/** Severity plus the display-only "quantum" bucket used by the landing sample. */
export type PillKind = Severity | 'quantum';

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

const PILL_TONE: Record<PillKind, SiteTone> = {
  critical: 'crit',
  high: 'high',
  medium: 'med',
  low: 'low',
  info: 'muted',
  quantum: 'violet',
};

const PILL_LABEL: Record<PillKind, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
  quantum: 'Quantum',
};

/** Small uppercase badge. `tone` is exposed as data-tone for tests and styling hooks. */
export const TonePill: React.FC<{
  tone: SiteTone;
  children: React.ReactNode;
  sx?: Record<string, unknown>;
}> = ({ tone, children, sx }) => (
  <Box
    component="span"
    data-tone={tone}
    sx={{
      display: 'inline-block',
      fontSize: '10.5px',
      fontWeight: 800,
      letterSpacing: '0.08em',
      textTransform: 'uppercase',
      px: '9px',
      py: '4px',
      borderRadius: '7px',
      lineHeight: 1.3,
      color: TONES[tone].fg,
      background: TONES[tone].bg,
      ...sx,
    }}
  >
    {children}
  </Box>
);

/** Unknown severities from the API fall back to a muted pill instead of crashing the page. */
export const SeverityPill: React.FC<{ kind: PillKind }> = ({ kind }) => (
  <TonePill
    tone={PILL_TONE[kind] ?? 'muted'}
    sx={{
      alignSelf: 'start',
      justifySelf: { xs: 'start', sm: 'stretch' },
      textAlign: 'center',
      px: { xs: '10px', sm: 0 },
      py: '5px',
    }}
  >
    {PILL_LABEL[kind] ?? kind}
  </TonePill>
);

/** Amber "Sample data" style tag. */
export const SampleTag: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <Box
    component="span"
    sx={{
      display: 'inline-block',
      flexShrink: 0,
      fontSize: '10.5px',
      fontWeight: 700,
      letterSpacing: '0.1em',
      textTransform: 'uppercase',
      color: SH.high,
      background: SH.highDim,
      border: `1px solid ${SH.highBorder}`,
      px: '8px',
      py: '3px',
      borderRadius: '6px',
    }}
  >
    {children}
  </Box>
);

/** "1 Critical · 1 High · 3 Medium" chips. Zero counts are skipped. */
export const SeverityCounts: React.FC<{ counts: Partial<Record<Severity, number>> }> = ({
  counts,
}) => (
  <Box
    component="ul"
    sx={{ display: 'flex', gap: '7px', flexWrap: 'wrap', m: 0, p: 0, listStyle: 'none' }}
  >
    {SEVERITY_ORDER.map((sev) => {
      const n = counts[sev];
      if (!n) return null;
      const tone = TONES[PILL_TONE[sev]];
      return (
        <Box
          component="li"
          key={sev}
          sx={{
            fontSize: '12px',
            fontWeight: 700,
            px: '10px',
            py: '4px',
            borderRadius: '7px',
            color: tone.fg,
            background: tone.bg,
          }}
        >
          {n} {PILL_LABEL[sev]}
        </Box>
      );
    })}
  </Box>
);

const RING_RADIUS = 52;
export const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

/** Circular score gauge (0–100). */
export const ScoreRing: React.FC<{
  score: number;
  color: string;
  /** Marks the score as sample data, both visibly and for screen readers. */
  sample?: boolean;
  /** Animate the arc from empty when mounted. */
  animate?: boolean;
}> = ({ score, color, sample = false, animate = false }) => {
  const clamped = Math.max(0, Math.min(100, score));
  const offset = RING_CIRCUMFERENCE * (1 - clamped / 100);
  const caption = sample ? ['OF 100', 'SAMPLE'] : ['OF 100'];
  return (
    <Box
      role="img"
      aria-label={`${sample ? 'Sample score' : 'Score'} ${Math.round(clamped)} out of 100`}
      sx={{ position: 'relative', width: 128, height: 128, flexShrink: 0 }}
    >
      <svg
        viewBox="0 0 120 120"
        width="100%"
        height="100%"
        style={{ transform: 'rotate(-90deg)', overflow: 'visible' }}
      >
        <circle cx="60" cy="60" r={RING_RADIUS} fill="none" stroke={SH.surface3} strokeWidth="10" />
        <Box
          component="circle"
          cx="60"
          cy="60"
          r={RING_RADIUS}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          sx={{
            stroke: color,
            strokeDasharray: RING_CIRCUMFERENCE,
            strokeDashoffset: offset,
            filter: `drop-shadow(0 0 8px ${color})`,
            ...(animate && {
              animation: 'dlRingIn 1.3s cubic-bezier(.2,.8,.2,1)',
              '@keyframes dlRingIn': { from: { strokeDashoffset: RING_CIRCUMFERENCE } },
              '@media (prefers-reduced-motion: reduce)': { animation: 'none' },
            }),
          }}
        />
      </svg>
      <Box
        aria-hidden
        sx={{
          position: 'absolute',
          inset: 0,
          display: 'grid',
          placeContent: 'center',
          textAlign: 'center',
        }}
      >
        <Box component="b" sx={{ fontSize: '38px', letterSpacing: '-0.04em', lineHeight: 1 }}>
          {Math.round(clamped)}
        </Box>
        {caption.map((line, i) => (
          <Box
            component="span"
            key={line}
            sx={{
              fontSize: '12px',
              lineHeight: 1.3,
              color: SH.muted,
              mt: i === 0 ? '4px' : 0,
              letterSpacing: '0.06em',
            }}
          >
            {line}
          </Box>
        ))}
      </Box>
    </Box>
  );
};

/** Browser-window style card: three dots, URL, optional tag on the right. */
export const ReportFrame: React.FC<{
  url: string;
  tag?: React.ReactNode;
  children: React.ReactNode;
  labelledBy?: string;
}> = ({ url, tag, children, labelledBy }) => (
  <Box
    component="article"
    aria-labelledby={labelledBy}
    sx={{
      borderRadius: '22px',
      background: SH.surface,
      border: `1px solid ${SH.line2}`,
      boxShadow: '0 30px 80px rgba(0,0,0,.5)',
      overflow: 'hidden',
      minWidth: 0,
    }}
  >
    <Box
      sx={{
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        px: '18px',
        py: '12px',
        background: SH.bg2,
        borderBottom: `1px solid ${SH.line}`,
      }}
    >
      <WindowDots />
      <Box
        component="span"
        sx={{
          ml: '10px',
          fontFamily: SH.mono,
          fontSize: '12.5px',
          color: SH.muted,
          flex: 1,
          minWidth: 0,
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
        }}
      >
        {url}
      </Box>
      {tag}
    </Box>
    <Box sx={{ p: { xs: '18px', sm: '26px' } }}>{children}</Box>
  </Box>
);

export const WindowDots: React.FC = () => (
  <Box component="span" aria-hidden sx={{ display: 'inline-flex', gap: '7px' }}>
    {[0, 1, 2].map((i) => (
      <Box
        key={i}
        component="span"
        sx={{ width: 10, height: 10, borderRadius: '50%', background: SH.surface3 }}
      />
    ))}
  </Box>
);

/** Row with the score ring on the left and grade / counts on the right. */
export const ScoreHeader: React.FC<{ ring: React.ReactNode; children: React.ReactNode }> = ({
  ring,
  children,
}) => (
  <Box
    sx={{
      display: 'flex',
      flexDirection: { xs: 'column', sm: 'row' },
      gap: '24px',
      alignItems: { xs: 'flex-start', sm: 'center' },
      pb: '22px',
      borderBottom: `1px solid ${SH.line}`,
    }}
  >
    {ring}
    <Box sx={{ minWidth: 0 }}>{children}</Box>
  </Box>
);

export interface FindingCardProps {
  kind: PillKind;
  title: string;
  children: React.ReactNode;
  fix: React.ReactNode;
  sx?: Record<string, unknown>;
}

/** One finding: severity pill, title, body, and a "Fix:" line. */
export const FindingCard: React.FC<FindingCardProps> = ({ kind, title, children, fix, sx }) => (
  <Box
    component="li"
    sx={{
      ...sx,
      display: 'grid',
      gridTemplateColumns: { xs: '1fr', sm: '78px 1fr' },
      gap: { xs: '8px', sm: '14px' },
      px: '16px',
      py: '15px',
      borderRadius: '14px',
      background: SH.bg2,
      border: `1px solid ${SH.line}`,
    }}
  >
    <SeverityPill kind={kind} />
    <Box sx={{ minWidth: 0 }}>
      <Box
        component="h4"
        sx={{ m: 0, mb: '3px', fontSize: '15px', letterSpacing: '-0.015em', color: SH.text }}
      >
        {title}
      </Box>
      <Box sx={{ fontSize: '13.5px', color: SH.muted }}>{children}</Box>
      <Box sx={{ mt: '7px', fontSize: '12.5px', color: SH.faint }}>
        <Box component="b" sx={{ color: SH.mint, fontWeight: 700 }}>
          Fix:
        </Box>{' '}
        {fix}
      </Box>
    </Box>
  </Box>
);

export const FindingList: React.FC<{ children: React.ReactNode; label?: string }> = ({
  children,
  label,
}) => (
  <Box
    component="ul"
    aria-label={label}
    sx={{ display: 'grid', gap: '10px', mt: '20px', mb: 0, p: 0, listStyle: 'none' }}
  >
    {children}
  </Box>
);

/** Renders `like this` spans in plain copy as inline code. */
export function withInlineCode(text: string): React.ReactNode {
  return text.split('`').map((part, i) =>
    i % 2 === 1 ? (
      <Box component="code" key={i} sx={inlineCodeSx}>
        {part}
      </Box>
    ) : (
      <React.Fragment key={i}>{part}</React.Fragment>
    ),
  );
}

/** Info icon with a tooltip; keyboard-focusable so the hint is reachable without a mouse. */
export const InfoTip: React.FC<{ title: string }> = ({ title }) => (
  <Tooltip title={title}>
    <Box
      component="span"
      tabIndex={0}
      role="img"
      aria-label={title}
      sx={{
        position: 'relative',
        display: 'inline-flex',
        alignItems: 'center',
        cursor: 'help',
        borderRadius: '50%',
        // Invisible 44px hit area around the 12px icon.
        '&::after': { content: '""', position: 'absolute', inset: '-16px' },
      }}
    >
      <InfoOutlinedIcon sx={{ fontSize: 12, opacity: 0.6, color: SH.muted }} />
    </Box>
  </Tooltip>
);
