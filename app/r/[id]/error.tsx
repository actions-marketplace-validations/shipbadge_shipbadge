'use client';

import { Box } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';
import { btnMintSx, wrapSx } from '@/lib/ui/theme/styles';

/** The shared report could not be read (the database is down or slow). Never cached, never indexed. */
export default function SharedReportError({ reset }: { error: Error; reset: () => void }) {
  return (
    <Box component="section" sx={{ ...wrapSx, pt: { xs: '56px', sm: '96px' }, pb: '48px' }}>
      <meta name="robots" content="noindex, nofollow" />
      <Box component="h1" sx={{ m: 0, fontSize: '28px', color: SH.text }}>
        Shared report is temporarily unavailable
      </Box>
      <Box component="p" sx={{ color: SH.muted, fontSize: '17px', maxWidth: '56ch' }}>
        We could not load this report right now. Please try again in a moment.
      </Box>
      <Box component="button" type="button" onClick={reset} sx={{ ...btnMintSx, mt: '12px' }}>
        Try again
      </Box>
    </Box>
  );
}
