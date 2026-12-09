'use client';

import React from 'react';
import { Box } from '@mui/material';
import NextLink from 'next/link';
import {
  BRAND,
  COMMUNITY_LINKS,
  LEGAL_LINKS,
  SECTION_LINKS,
  type SiteLink,
} from '@/lib/ui/siteConfig';
import { SH } from '@/lib/ui/theme/tokens';
import { wrapSx } from '@/lib/ui/theme/styles';
import { Logo } from '@/components/Logo';
import { sectionHref } from '@/components/SiteNav';

/** 44px rows so every footer link meets the touch-target minimum. */
const linkSx = {
  display: 'flex',
  alignItems: 'center',
  minHeight: 44,
  color: SH.muted,
  textDecoration: 'none',
  '&:hover': { color: SH.text },
} as const;

const PRODUCT_SECTIONS = new Set(['how', 'agent-exposure', 'agents']);

const Column: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <Box component="nav" aria-label={title} sx={{ display: 'grid', alignContent: 'start' }}>
    <Box
      component="h2"
      sx={{ m: 0, mb: '2px', color: SH.text, fontSize: '13px', letterSpacing: '0.04em' }}
    >
      {title}
    </Box>
    {children}
  </Box>
);

const InternalLinks: React.FC<{ links: SiteLink[] }> = ({ links }) => (
  <>
    {links.map((l) => (
      <Box component={NextLink} key={l.to} href={l.to} sx={linkSx}>
        {l.label}
      </Box>
    ))}
  </>
);

export const SiteFooter: React.FC = () => (
  <Box
    component="footer"
    sx={{
      borderTop: `1px solid ${SH.line}`,
      mt: { xs: '60px', sm: '90px' },
      pt: '44px',
      pb: { xs: 'calc(40px + env(safe-area-inset-bottom, 0px))', sm: '56px' },
      color: SH.muted,
      fontSize: '14px',
    }}
  >
    <Box sx={wrapSx}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', gap: '30px', flexWrap: 'wrap' }}>
        <Box sx={{ display: 'grid', gap: '8px', alignContent: 'start', maxWidth: '34ch' }}>
          <Box
            component={NextLink}
            href="/"
            sx={{
              display: 'flex',
              alignItems: 'center',
              minHeight: 44,
              gap: '10px',
              fontWeight: 750,
              letterSpacing: '-0.03em',
              fontSize: '18px',
              color: SH.text,
              textDecoration: 'none',
            }}
          >
            <Logo focusDot={false} />
            {BRAND.name}
          </Box>
          <span>{BRAND.tagline}</span>
        </Box>
        <Column title="Product">
          {SECTION_LINKS.filter((l) => PRODUCT_SECTIONS.has(l.to)).map((l) => (
            <Box component={NextLink} key={l.to} href={sectionHref(l.to)} sx={linkSx}>
              {l.label}
            </Box>
          ))}
          <Box component={NextLink} href="/scan" sx={linkSx}>
            Scanner
          </Box>
          <Box component="a" href="/openapi.json" sx={linkSx}>
            API
          </Box>
          <Box component={NextLink} href="/methodology" sx={linkSx}>
            How scoring works
          </Box>
          <Box component={NextLink} href="/bot" sx={linkSx}>
            DeploylensBot
          </Box>
        </Column>
        <Column title="Community">
          {COMMUNITY_LINKS.map((l) => (
            <Box
              component="a"
              key={l.to}
              href={l.to}
              target="_blank"
              rel="noopener noreferrer"
              sx={linkSx}
            >
              {l.label}
            </Box>
          ))}
        </Column>
        <Column title="Legal">
          <InternalLinks links={LEGAL_LINKS} />
        </Column>
      </Box>
      <Box
        sx={{
          mt: '34px',
          pt: '22px',
          borderTop: `1px solid ${SH.line}`,
          fontSize: '12.5px',
          color: SH.faint,
          display: 'flex',
          justifyContent: 'space-between',
          gap: '16px',
          flexWrap: 'wrap',
        }}
      >
        <span>
          {BRAND.name} · {BRAND.domain}
        </span>
        <span>Scans are best-effort and are not a security guarantee.</span>
      </Box>
    </Box>
  </Box>
);
