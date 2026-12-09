'use client';

import React from 'react';
import { Box, Tooltip } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';
import { Icon } from '@/components/Icon';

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
      <Icon name="info" size={12} opacity={0.6} color={SH.muted} />
    </Box>
  </Tooltip>
);
