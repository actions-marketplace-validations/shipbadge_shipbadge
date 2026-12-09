'use client';

import React from 'react';
import { Box } from '@mui/material';
import NextLink from 'next/link';
import { SH, TONES, type SiteTone } from '@/lib/ui/theme/tokens';
import { inlineCodeSx } from '@/lib/ui/theme/styles';

/** Presentational pieces for /methodology. Data comes in as props from the server page. */

const SEVERITY_TONE: Record<string, SiteTone> = {
  critical: 'crit',
  high: 'high',
  medium: 'med',
  low: 'low',
  info: 'muted',
};

/** Tone of the first severity word in a label such as "critical or high" or "low (info when ...)". */
function toneOf(severity: string): SiteTone {
  const first = /critical|high|medium|low|info/.exec(severity)?.[0] ?? 'info';
  return SEVERITY_TONE[first];
}

export const SeverityChip: React.FC<{ severity: string }> = ({ severity }) => {
  const tone = TONES[toneOf(severity)];
  return (
    <Box
      component="span"
      sx={{
        display: 'inline-block',
        fontSize: '12.5px',
        fontWeight: 700,
        lineHeight: 1.3,
        px: '8px',
        py: '2px',
        borderRadius: '6px',
        color: tone.fg,
        background: tone.bg,
      }}
    >
      {severity}
    </Box>
  );
};

const cardSx = {
  listStyle: 'none',
  m: 0,
  p: '14px 16px',
  borderRadius: '14px',
  background: SH.surface,
  border: `1px solid ${SH.line}`,
  display: 'grid',
  gap: '6px',
  minWidth: 0,
  overflowWrap: 'anywhere',
} as const;

const textSx = { m: 0, color: SH.muted, fontSize: '15px', lineHeight: 1.55 } as const;

export interface CheckCardData {
  id: string;
  name: string;
  looksFor: string;
  severity: string;
  why: string;
  badges: string[];
}

export const CheckList: React.FC<{ checks: CheckCardData[] }> = ({ checks }) => (
  <Box component="ul" sx={{ m: 0, mt: '12px', p: 0, display: 'grid', gap: '10px' }}>
    {checks.map((c) => (
      <Box component="li" key={c.id} sx={cardSx} data-check-id={c.id}>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px' }}>
          <Box component="h4" sx={{ m: 0, fontSize: '16px', color: SH.text }}>
            {c.name}
          </Box>
          <SeverityChip severity={c.severity} />
          {c.badges.map((b) => (
            <Box
              key={b}
              component="span"
              sx={{
                fontSize: '12.5px',
                color: SH.muted,
                border: `1px solid ${SH.line2}`,
                borderRadius: '6px',
                px: '7px',
                py: '1px',
              }}
            >
              {b}
            </Box>
          ))}
        </Box>
        <Box component="p" sx={textSx}>
          <strong>Looks for:</strong> {c.looksFor}
        </Box>
        <Box component="p" sx={textSx}>
          <strong>Why:</strong> {c.why}
        </Box>
      </Box>
    ))}
  </Box>
);

export interface FactRow {
  label: string;
  value: string;
}

/** Label and value pairs as a definition list that wraps on narrow screens (no table, no scroll). */
export const FactList: React.FC<{ rows: FactRow[]; label: string }> = ({ rows, label }) => (
  <Box role="group" aria-label={label} sx={{ mt: '12px' }}>
    <Box
      component="dl"
      sx={{
        m: 0,
        display: 'grid',
        gap: '8px',
        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 220px), 1fr))',
      }}
    >
      {rows.map((r) => (
        <Box
          key={r.label}
          sx={{
            p: '10px 14px',
            borderRadius: '12px',
            background: SH.surface,
            border: `1px solid ${SH.line}`,
            minWidth: 0,
          }}
        >
          <Box component="dt" sx={{ fontSize: '13px', color: SH.muted, overflowWrap: 'anywhere' }}>
            {r.label}
          </Box>
          <Box component="dd" sx={{ m: 0, fontSize: '20px', fontWeight: 750, color: SH.text }}>
            {r.value}
          </Box>
        </Box>
      ))}
    </Box>
  </Box>
);

export const Mono: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <Box component="code" sx={inlineCodeSx}>
    {children}
  </Box>
);

/** In-page contents list; each link is a 44px-high row so it is easy to tap. */
export const Toc: React.FC<{ items: { href: string; label: string }[] }> = ({ items }) => (
  <Box
    component="nav"
    aria-label="On this page"
    sx={{ display: 'grid', mt: '14px', maxWidth: '62ch' }}
  >
    {items.map((i) => (
      <Box
        key={i.href}
        component={NextLink}
        href={i.href}
        sx={{
          display: 'flex',
          alignItems: 'center',
          minHeight: 44,
          color: SH.mint,
          fontSize: '16px',
          borderTop: `1px solid ${SH.line}`,
        }}
      >
        {i.label}
      </Box>
    ))}
  </Box>
);
