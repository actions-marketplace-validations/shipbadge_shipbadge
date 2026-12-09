import type { Metadata } from 'next';
import { Box } from '@mui/material';
import { SxLink } from '@/components/SxLink';
import { SH } from '@/lib/ui/theme/tokens';
import { btnGhostSx, btnMintSx, h2Sx, wrapSx } from '@/lib/ui/theme/styles';

/** Never indexed, whatever SITE_INDEXABLE says: a missing page is not content. */
export const metadata: Metadata = {
  title: 'Page not found',
  robots: { index: false, follow: false },
};

/** Branded 404, rendered inside the site layout (nav and footer come from the root layout). */
export default function NotFound() {
  return (
    <Box
      component="section"
      aria-labelledby="dl-404-heading"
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
        Error 404
      </Box>
      <Box
        component="h1"
        id="dl-404-heading"
        sx={{ ...h2Sx, fontSize: 'clamp(32px, 5vw, 48px)', maxWidth: '18ch' }}
      >
        Page not found
      </Box>
      <Box component="p" sx={{ color: SH.muted, fontSize: '17px', maxWidth: '52ch', mt: '14px' }}>
        That address does not lead anywhere on Deploylens. The page may have moved, or the link may
        have a typo.
      </Box>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '12px', mt: '28px' }}>
        <SxLink href="/scan" sx={btnMintSx}>
          Scan a site free
        </SxLink>
        <SxLink href="/" sx={btnGhostSx}>
          Back to home
        </SxLink>
      </Box>
    </Box>
  );
}
