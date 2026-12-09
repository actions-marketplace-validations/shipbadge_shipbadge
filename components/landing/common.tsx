'use client';

import React from 'react';
import { Box } from '@mui/material';
import type { SxProps, Theme } from '@mui/material';
import { eyebrowSx, h2Sx, sectionSx, subSx, wrapSx } from '@/lib/ui/theme/styles';

/** <section> with the redesign's vertical rhythm, an anchor id and a labelled heading. */
export const Section: React.FC<{
  id: string;
  children: React.ReactNode;
  sx?: SxProps<Theme>;
  innerSx?: SxProps<Theme>;
}> = ({ id, children, sx, innerSx }) => (
  <Box
    component="section"
    id={id}
    aria-labelledby={`${id}-heading`}
    sx={[sectionSx, ...(Array.isArray(sx) ? sx : [sx])]}
  >
    <Box sx={[wrapSx, ...(Array.isArray(innerSx) ? innerSx : [innerSx])]}>{children}</Box>
  </Box>
);

export const SectionHead: React.FC<{
  id: string;
  eyebrow: string;
  title: string;
  sub?: string;
  mb?: string | number;
}> = ({ id, eyebrow, title, sub, mb = '44px' }) => (
  <Box sx={{ mb }}>
    <Box sx={eyebrowSx}>{eyebrow}</Box>
    <Box component="h2" id={`${id}-heading`} sx={h2Sx}>
      {title}
    </Box>
    {sub && (
      <Box component="p" sx={subSx}>
        {sub}
      </Box>
    )}
  </Box>
);
