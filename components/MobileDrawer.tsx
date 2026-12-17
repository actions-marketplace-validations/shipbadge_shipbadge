'use client';

import React from 'react';
import { Box, Drawer } from '@mui/material';
import { Icon } from '@/components/Icon';
import NextLink from 'next/link';
import { BRAND, PAGE_LINKS, SECTION_LINKS, sectionHref } from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';
import { focusRingSx } from '@/lib/ui/theme/styles';
import { iconButtonSx, navLinkSx } from '@/components/navStyles';

/** The slide-out menu. Split from SiteNav so the drawer code only loads when the menu is first used. */
export default function MobileDrawer({ onClose: close }: { onClose: () => void }) {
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
    <Drawer
      anchor="right"
      open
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
            ...focusRingSx,
          },
        },
      }}
    >
      <Box component="nav" aria-label="Site menu">
        <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
          <Box
            component="button"
            type="button"
            aria-label="Close menu"
            onClick={close}
            sx={iconButtonSx}
          >
            <Icon name="close" />
          </Box>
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
        {PAGE_LINKS.map((l) => (
          <Box component={NextLink} key={l.to} href={l.to} onClick={close} sx={drawerLinkSx}>
            {l.label}
          </Box>
        ))}
      </Box>
    </Drawer>
  );
}
