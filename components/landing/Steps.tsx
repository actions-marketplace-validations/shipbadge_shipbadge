'use client';

import React from 'react';
import { Box } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';
import { cardSx } from '@/lib/ui/theme/styles';
import { Section, SectionHead } from '@/components/landing/common';
import { STEP_CHIPS } from '@/lib/ui/content';

const STEPS: { title: string; body: string; chips?: string[] }[] = [
  {
    title: 'Paste a URL',
    body: 'Point us at a staging or live site. Nothing to install and no code access needed. Agents can call the same scan over HTTP.',
  },
  {
    title: 'We check the outside',
    body: 'Passive, read-only checks of what any visitor, or attacker, could already see.',
    chips: STEP_CHIPS,
  },
  {
    title: 'Get a score and fixes',
    body: 'Findings ranked by severity, each with a one-line fix you can paste into your AI coding tool.',
  },
];

export const StepsSection: React.FC = () => (
  <Section id="how">
    <SectionHead id="how" eyebrow="How it works" title="From URL to a ranked fix list." />
    <Box
      component="ol"
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' },
        gap: '18px',
        m: 0,
        p: 0,
        listStyle: 'none',
      }}
    >
      {STEPS.map((s, i) => (
        <Box component="li" key={s.title} sx={{ ...cardSx, p: '28px' }}>
          <Box
            aria-hidden
            sx={{
              width: 34,
              height: 34,
              borderRadius: '10px',
              display: 'grid',
              placeItems: 'center',
              background: SH.mintDim,
              color: SH.mint,
              fontWeight: 800,
              fontSize: '15px',
              mb: '18px',
              fontFamily: SH.mono,
            }}
          >
            {i + 1}
          </Box>
          <Box component="h3" sx={{ m: 0, mb: '8px', fontSize: '20px', letterSpacing: '-0.025em' }}>
            {s.title}
          </Box>
          <Box component="p" sx={{ m: 0, color: SH.muted, fontSize: '15px' }}>
            {s.body}
          </Box>
          {s.chips && (
            <Box
              component="ul"
              aria-label="Checks"
              sx={{
                display: 'flex',
                flexWrap: 'wrap',
                gap: '6px',
                mt: '16px',
                mb: 0,
                p: 0,
                listStyle: 'none',
              }}
            >
              {s.chips.map((c) => (
                <Box
                  component="li"
                  key={c}
                  sx={{
                    fontFamily: SH.mono,
                    fontSize: '11.5px',
                    color: SH.muted,
                    background: SH.bg2,
                    border: `1px solid ${SH.line}`,
                    px: '9px',
                    py: '4px',
                    borderRadius: '7px',
                  }}
                >
                  {c}
                </Box>
              ))}
            </Box>
          )}
        </Box>
      ))}
    </Box>
  </Section>
);
