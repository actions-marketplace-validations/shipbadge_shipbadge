'use client';

import React from 'react';
import { Box } from '@mui/material';
import { CopyButton } from '@/components/CopyButton';
import { ciWorkflowStep } from '@/lib/ui/ciSnippet';
import { SH } from '@/lib/ui/theme/tokens';

/** "Gate this in CI": a collapsible card with a ready workflow step for the scanned site. */
export const CiSnippet: React.FC<{ targetUrl: string }> = ({ targetUrl }) => {
  const step = ciWorkflowStep(targetUrl);
  if (step === null) return null;
  return (
    <Box
      component="details"
      data-testid="ci-snippet"
      sx={{
        mt: '20px',
        px: { xs: '14px', sm: '18px' },
        borderRadius: '14px',
        border: `1px solid ${SH.line2}`,
        background: SH.bg2,
      }}
    >
      <Box
        component="summary"
        sx={{
          display: 'flex',
          alignItems: 'center',
          minHeight: 48,
          cursor: 'pointer',
          fontSize: '15px',
          fontWeight: 700,
          color: SH.text,
          '&:focus-visible': { outline: `2px solid ${SH.mint}`, outlineOffset: '2px' },
        }}
      >
        Gate this in CI
      </Box>
      <Box component="p" sx={{ m: '0 0 10px', fontSize: '13.5px', color: SH.muted }}>
        Add this step to a GitHub Actions workflow to fail the build when a high or critical finding
        appears. Only scan sites you own or are allowed to test.
      </Box>
      <Box
        component="pre"
        aria-label="GitHub Actions workflow step"
        data-testid="ci-snippet-code"
        sx={{
          m: 0,
          p: '10px 12px',
          fontFamily: SH.mono,
          fontSize: '12.5px',
          lineHeight: 1.6,
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
          borderRadius: '8px',
          background: SH.codeBg,
          border: `1px solid ${SH.line}`,
          color: SH.code,
        }}
      >
        {step}
      </Box>
      <Box sx={{ my: '12px' }}>
        <CopyButton text={step} label="Copy CI step" accent />
      </Box>
    </Box>
  );
};
