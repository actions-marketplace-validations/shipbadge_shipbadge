'use client';

import React, { useEffect } from 'react';
import { Box } from '@mui/material';
import { usePathname } from 'next/navigation';
import { SH } from '@/lib/ui/theme/tokens';
import { focusRingSx } from '@/lib/ui/theme/styles';
import { SiteNav } from '@/components/SiteNav';
import { SiteFooter } from '@/components/SiteFooter';

const MAIN_ID = 'dl-main';

/** Element id from a URL hash. Malformed escapes like `#50%off` fall back to the raw text. */
function hashTargetId(hash: string): string {
  const raw = hash.slice(1);
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Client-side navigations keep the old scroll position and ignore #hash targets. Scroll to the named
 * section when there is a hash, otherwise start at the top. `window` and `document` are only touched
 * inside the effect, never during render.
 */
function useScrollOnNavigate() {
  const pathname = usePathname();
  useEffect(() => {
    const hash = window.location.hash;
    const target = hash ? document.getElementById(hashTargetId(hash)) : null;
    if (target) {
      target.scrollIntoView?.({ block: 'start' });
    } else if (!hash) {
      window.scrollTo(0, 0);
    }
  }, [pathname]);
}

/** Page shell for the site pages: background, sticky nav, footer, skip link. */
export const SiteLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  useScrollOnNavigate();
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
      <SiteNav />
      <Box component="main" id={MAIN_ID} tabIndex={-1} sx={{ outline: 'none' }}>
        {children}
      </Box>
      <SiteFooter />
    </Box>
  );
};
