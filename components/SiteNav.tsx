'use client';

import React, { useState } from 'react';
import { Box } from '@mui/material';
import { Icon } from '@/components/Icon';
import dynamic from 'next/dynamic';
import NextLink from 'next/link';
import { useRouter } from 'next/navigation';
import { BRAND, PAGE_LINKS, SECTION_LINKS, sectionHref } from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';
import { btnMintSx, btnSmSx, wrapSx } from '@/lib/ui/theme/styles';
import { Logo } from '@/components/Logo';
import { iconButtonSx, navLinkSx } from '@/components/navStyles';
import { focusScanInput } from '@/components/ScanBar';

const loadDrawer = () => import('@/components/MobileDrawer');
const MobileDrawer = dynamic(loadDrawer);

const MobileMenu: React.FC = () => {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Box
        component="button"
        type="button"
        aria-label="Open menu"
        aria-expanded={open}
        aria-controls="dl-mobile-menu"
        onClick={() => setOpen(true)}
        onPointerEnter={() => void loadDrawer()}
        onFocus={() => void loadDrawer()}
        sx={{ ...iconButtonSx, display: { xs: 'inline-flex', lg: 'none' } }}
      >
        <Icon name="menu" />
      </Box>
      {open && <MobileDrawer onClose={() => setOpen(false)} />}
    </>
  );
};

const ScanFreeButton: React.FC = () => {
  const router = useRouter();
  return (
    <Box
      component="button"
      type="button"
      onClick={() => {
        if (!focusScanInput()) router.push('/scan');
      }}
      sx={{ ...btnMintSx, ...btnSmSx }}
    >
      Scan free
    </Box>
  );
};

export const SiteNav: React.FC = () => (
  <Box
    component="header"
    sx={{
      position: 'sticky',
      top: 0,
      zIndex: 50,
      background: SH.navBg,
      backdropFilter: 'blur(14px)',
      WebkitBackdropFilter: 'blur(14px)',
      borderBottom: `1px solid ${SH.line}`,
    }}
  >
    <Box
      sx={{
        ...wrapSx,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        height: 64,
        gap: 2,
      }}
    >
      <Box
        component={NextLink}
        href="/"
        aria-label={`${BRAND.name} home`}
        sx={{
          display: 'flex',
          alignItems: 'center',
          gap: '10px',
          fontWeight: 750,
          letterSpacing: '-0.03em',
          fontSize: '18px',
          color: SH.text,
          textDecoration: 'none',
          minHeight: 44,
        }}
      >
        <Logo />
        {BRAND.name}
      </Box>

      <Box
        component="nav"
        aria-label="Main"
        sx={{ display: { xs: 'none', lg: 'flex' }, alignItems: 'center', gap: '22px' }}
      >
        {SECTION_LINKS.map((l) => (
          <Box component={NextLink} key={l.to} href={sectionHref(l.to)} sx={navLinkSx}>
            {l.label}
          </Box>
        ))}
        {PAGE_LINKS.map((l) => (
          <Box component={NextLink} key={l.to} href={l.to} sx={navLinkSx}>
            {l.label}
          </Box>
        ))}
      </Box>

      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <ScanFreeButton />
        <MobileMenu />
      </Box>
    </Box>
  </Box>
);
