'use client';

import React from 'react';
import { Box } from '@mui/material';
import { useRouter } from 'next/navigation';

import { useFreeScansLabel } from '@/lib/ui/useFreeScansLabel';
import { SH } from '@/lib/ui/theme/tokens';
import { btnMintSx, h2Sx, wrapSx } from '@/lib/ui/theme/styles';
import { focusScanInput } from '@/components/ScanBar';

export const FinalCta: React.FC = () => {
  const router = useRouter();
  const freeScans = useFreeScansLabel();
  return (
    <Box component="section" aria-labelledby="cta-heading" sx={wrapSx}>
      <Box
        sx={{
          textAlign: 'center',
          px: { xs: '18px', sm: '20px' },
          py: { xs: '48px', sm: '70px' },
          borderRadius: '26px',
          background: `radial-gradient(ellipse 60% 120% at 50% 0%, rgba(62,224,176,.16), transparent 65%), ${SH.surface}`,
          border: `1px solid ${SH.line2}`,
        }}
      >
        <Box
          component="h2"
          id="cta-heading"
          sx={{ ...h2Sx, mx: 'auto', mb: '12px', maxWidth: '18ch' }}
        >
          Scan it before someone else does.
        </Box>
        <Box component="p" sx={{ color: SH.muted, mt: 0, mb: '26px' }}>
          {['Free quick scans', freeScans, 'no signup'].filter(Boolean).join(' · ')}
        </Box>
        <Box
          component="button"
          type="button"
          onClick={() => {
            if (!focusScanInput()) router.push('/scan');
          }}
          sx={btnMintSx}
        >
          Scan free →
        </Box>
      </Box>
    </Box>
  );
};
