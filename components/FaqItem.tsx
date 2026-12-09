'use client';

import React from 'react';
import { Box } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';

/** Native <details>/<summary> disclosure: keyboard and screen-reader accessible for free. */
export const FaqItem: React.FC<{ question: string; answer: React.ReactNode }> = ({
  question,
  answer,
}) => (
  <Box
    component="details"
    sx={{
      borderBottom: `1px solid ${SH.line}`,
      py: '20px',
      '&[open] summary::after': { transform: 'rotate(45deg)' },
    }}
  >
    <Box
      component="summary"
      sx={{
        cursor: 'pointer',
        listStyle: 'none',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        gap: '16px',
        minHeight: 44,
        fontSize: '17px',
        fontWeight: 650,
        letterSpacing: '-0.02em',
        color: SH.text,
        '&::-webkit-details-marker': { display: 'none' },
        '&::after': {
          content: '"+"',
          fontSize: '24px',
          color: SH.mint,
          fontWeight: 400,
          transition: 'transform .2s',
        },
      }}
    >
      {question}
    </Box>
    <Box
      component="p"
      sx={{ mt: '12px', mb: 0, color: SH.muted, fontSize: '15px', maxWidth: '64ch' }}
    >
      {answer}
    </Box>
  </Box>
);
