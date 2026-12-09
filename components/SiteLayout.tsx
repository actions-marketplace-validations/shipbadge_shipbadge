import React from 'react';
import { Box } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';
import { focusRingSx } from '@/lib/ui/theme/styles';
import { SiteNav } from '@/components/SiteNav';
import { SiteFooter } from '@/components/SiteFooter';
import { ScrollOnNavigate } from '@/components/ScrollOnNavigate';

const MAIN_ID = 'dl-main';

/** Page shell for the site pages: background, sticky nav, footer, skip link. */
export const SiteLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  return (
    <Box
      data-testid="dl-site"
      sx={{
        minHeight: '100vh',
        backgroundColor: SH.bg,
        color: SH.text,
        fontFamily: SH.font,
        lineHeight: 1.5,
        WebkitFontSmoothing: 'antialiased',
        overflowX: 'clip',
        backgroundImage: [
          'radial-gradient(ellipse 70% 40% at 50% -5%, rgba(62,224,176,.10), transparent 60%)',
          'linear-gradient(rgba(160,180,210,.03) 1px, transparent 1px)',
          'linear-gradient(90deg, rgba(160,180,210,.03) 1px, transparent 1px)',
        ].join(', '),
        backgroundSize: 'auto, 56px 56px, 56px 56px',
        backgroundRepeat: 'no-repeat, repeat, repeat',
        '& *, & *::before, & *::after': { boxSizing: 'border-box' },
        ...focusRingSx,
      }}
    >
      <Box
        component="a"
        href={`#${MAIN_ID}`}
        sx={{
          position: 'absolute',
          left: 12,
          top: -60,
          zIndex: 60,
          px: 2,
          py: 1,
          borderRadius: '10px',
          background: SH.mint,
          color: SH.onMint,
          fontWeight: 700,
          textDecoration: 'none',
          '&:focus': { top: 12 },
        }}
      >
        Skip to content
      </Box>
      <ScrollOnNavigate />
      <SiteNav />
      <Box component="main" id={MAIN_ID} tabIndex={-1} sx={{ outline: 'none' }}>
        {children}
      </Box>
      <SiteFooter />
    </Box>
  );
};
