import type { Metadata } from 'next';
import { Box } from '@mui/material';
import { SxLink } from '@/components/SxLink';
import { SH } from '@/lib/ui/theme/tokens';
import { btnGhostSx, btnMintSx, h2Sx, wrapSx } from '@/lib/ui/theme/styles';

export const metadata: Metadata = {
  title: 'Shared report not found',
  robots: { index: false, follow: false },
};

/** Shown for an unknown or expired share id. */
export default function SharedReportNotFound() {
  return (
    <Box
      component="section"
      aria-labelledby="dl-share-404-heading"
      sx={{ ...wrapSx, pt: { xs: '56px', sm: '96px' }, pb: { xs: '24px', sm: '48px' } }}
    >
      <Box
        sx={{
          color: SH.mint,
          fontSize: '13px',
          fontWeight: 700,
          letterSpacing: '0.14em',
          textTransform: 'uppercase',
          mb: '12px',
        }}
      >
        Shared report
      </Box>
      <Box
        component="h1"
        id="dl-share-404-heading"
        sx={{ ...h2Sx, fontSize: 'clamp(30px, 5vw, 46px)', maxWidth: '22ch' }}
      >
        This report link has expired or does not exist
      </Box>
      <Box component="p" sx={{ color: SH.muted, fontSize: '17px', maxWidth: '56ch', mt: '14px' }}>
        Shared report links work for 30 days after they are created. The link may be mistyped, or
        its time may be up. You can scan the site again and share a new link.
      </Box>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '12px', mt: '28px' }}>
        <SxLink href="/scan" sx={btnMintSx}>
          Scan your own site
        </SxLink>
        <SxLink href="/" sx={btnGhostSx}>
          Back to home
        </SxLink>
      </Box>
    </Box>
  );
}
