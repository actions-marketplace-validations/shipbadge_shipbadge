'use client';

import React from 'react';
import { Box } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';
import { cardSx } from '@/lib/ui/theme/styles';
import { Section, SectionHead } from '@/components/landing/common';
import { AI_READY_CHECKS } from '@/lib/ui/content';

const POINTS: { title: string; body: string }[] = [
  {
    title: 'What agents can see',
    body: 'AI crawlers and coding agents read your robots.txt, llms.txt, sitemap and home page. We check what they find, passively, with a few extra GET requests.',
  },
  {
    title: 'Your choice, not a verdict',
    body: 'Blocking AI bots is a valid choice and never a failure. The score only asks that you decided, and that nothing private is advertised to agents.',
  },
  {
    title: 'Separate from security',
    body: 'The AI-ready score sits next to the security score and never changes it. Leaks found along the way, such as private paths in llms.txt, also show up as normal findings.',
  },
  {
    title: 'A free badge at 80 and 80',
    body: 'When the AI-ready score and the security score are both 80 or above and there is no critical or high finding, you can embed an agent-ready badge for your home page. It is valid for 30 days.',
  },
];

export const AgentExposureSection: React.FC = () => (
  <Section id="agent-exposure">
    <SectionHead
      id="agent-exposure"
      eyebrow="Agent exposure"
      title="What can AI agents see on your site?"
      sub="A second score for the AI era: seven passive checks of what AI agents and crawlers find, and what they should not."
    />
    <Box
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1.1fr 1fr' },
        gap: '18px',
        alignItems: 'start',
      }}
    >
      <Box
        component="ul"
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)' },
          gap: '14px',
          m: 0,
          p: 0,
          listStyle: 'none',
        }}
      >
        {POINTS.map((p) => (
          <Box component="li" key={p.title} sx={{ ...cardSx, p: '22px' }}>
            <Box
              component="h3"
              sx={{ m: 0, mb: '6px', fontSize: '17px', letterSpacing: '-0.02em' }}
            >
              {p.title}
            </Box>
            <Box component="p" sx={{ m: 0, color: SH.muted, fontSize: '14.5px' }}>
              {p.body}
            </Box>
          </Box>
        ))}
      </Box>
      <Box sx={{ ...cardSx, p: '22px' }}>
        <Box component="h3" sx={{ m: 0, mb: '10px', fontSize: '17px', letterSpacing: '-0.02em' }}>
          The seven checks
        </Box>
        <Box component="ol" sx={{ m: 0, pl: '22px', color: SH.muted, fontSize: '14.5px' }}>
          {AI_READY_CHECKS.map((c) => (
            <Box component="li" key={c} sx={{ py: '3px' }}>
              {c}
            </Box>
          ))}
        </Box>
      </Box>
    </Box>
  </Section>
);
