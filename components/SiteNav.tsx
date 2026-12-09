'use client';

import React, { useState } from 'react';
import { Box, Drawer, IconButton } from '@mui/material';
import MenuIcon from '@mui/icons-material/Menu';
import CloseIcon from '@mui/icons-material/Close';
import NextLink from 'next/link';
import { useRouter } from 'next/navigation';
import { BRAND, SECTION_LINKS } from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';
import { btnMintSx, btnSmSx, wrapSx } from '@/lib/ui/theme/styles';
import { Logo } from '@/components/Logo';
import { focusScanInput } from '@/components/ScanBar';

const navLinkSx = {
  color: SH.muted,
  fontSize: '14px',
  fontWeight: 500,
  textDecoration: 'none',
  display: 'inline-flex',
  alignItems: 'center',
  minHeight: 44,
  whiteSpace: 'nowrap',
  background: 'none',
  border: 0,
  p: 0,
  cursor: 'pointer',
  fontFamily: 'inherit',
  '&:hover': { color: SH.text },
} as const;

export const sectionHref = (id: string) => `/#${id}`;

const MobileMenu: React.FC = () => {
  const [open, setOpen] = useState(false);
  const close = () => setOpen(false);
  const groupLabelSx = {
    fontSize: '11px',
    fontWeight: 700,
    letterSpacing: '0.12em',
    textTransform: 'uppercase',
    color: SH.faint,
    mt: 2,
    mb: 0.5,
  } as const;
  const drawerLinkSx = {
    ...navLinkSx,
    display: 'flex',
    fontSize: '16px',
    color: SH.text,
  } as const;

  return (
    <>
      <IconButton
        aria-label="Open menu"
        aria-expanded={open}
        aria-controls="dl-mobile-menu"
        onClick={() => setOpen(true)}
        sx={{ display: { xs: 'inline-flex', lg: 'none' }, color: SH.text, width: 44, height: 44 }}
      >
        <MenuIcon />
      </IconButton>
      <Drawer
        anchor="right"
        open={open}
        onClose={close}
        slotProps={{
          paper: {
            id: 'dl-mobile-menu',
            sx: {
              width: 'min(320px, 86vw)',
              background: SH.bg2,
              color: SH.text,
              fontFamily: SH.font,
              borderLeft: `1px solid ${SH.line2}`,
              px: 3,
              py: 2,
              backgroundImage: 'none',
            },
          },
        }}
      >
        <Box component="nav" aria-label="Site menu">
          <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
            <IconButton
              aria-label="Close menu"
              onClick={close}
              sx={{ color: SH.text, width: 44, height: 44 }}
            >
              <CloseIcon />
            </IconButton>
          </Box>
          <Box sx={{ ...groupLabelSx, mt: 0 }}>{BRAND.name}</Box>
          {SECTION_LINKS.map((l) => (
            <Box
              component={NextLink}
              key={l.to}
              href={sectionHref(l.to)}
              onClick={close}
              sx={drawerLinkSx}
            >
              {l.label}
            </Box>
          ))}
          <Box component={NextLink} href="/scan" onClick={close} sx={drawerLinkSx}>
            Scanner
          </Box>
        </Box>
      </Drawer>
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
      </Box>

      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <ScanFreeButton />
        <MobileMenu />
      </Box>
    </Box>
  </Box>
);
