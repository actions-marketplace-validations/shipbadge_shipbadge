import React from 'react';
import { Box } from '@mui/material';
import { SxLink } from '@/components/SxLink';
import { LAST_UPDATED } from '@/lib/site';
import { SH } from '@/lib/ui/theme/tokens';
import { eyebrowSx, inlineCodeSx, wrapSx } from '@/lib/ui/theme/styles';

/** Building blocks shared by the bot page and the legal pages (plain, text-first layout). */

const h2Sx = {
  m: 0,
  mt: '36px',
  mb: '8px',
  fontSize: '20px',
  letterSpacing: '-0.02em',
  color: SH.text,
} as const;
const pSx = { m: 0, color: SH.muted, fontSize: '16px', lineHeight: 1.6, maxWidth: '62ch' } as const;
const listSx = { ...pSx, pl: '22px', display: 'grid', gap: '6px' } as const;
const linkSx = { color: SH.mint } as const;

export const H2: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <Box component="h2" sx={h2Sx}>
    {children}
  </Box>
);

export const P: React.FC<{ children: React.ReactNode; gapTop?: boolean }> = ({
  children,
  gapTop = false,
}) => (
  <Box component="p" sx={gapTop ? { ...pSx, mt: '12px' } : pSx}>
    {children}
  </Box>
);

export const UL: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <Box component="ul" sx={listSx}>
    {children}
  </Box>
);

export const Code: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  // Short inline code (a flag such as `--api <url>`) never wraps mid-token; long strings may.
  <Box
    component="code"
    sx={
      typeof children === 'string' && children.length <= 24
        ? { ...inlineCodeSx, whiteSpace: 'nowrap' }
        : inlineCodeSx
    }
  >
    {children}
  </Box>
);

export const Pre: React.FC<{ children: string }> = ({ children }) => (
  <Box
    component="pre"
    sx={{
      mt: '12px',
      mb: 0,
      p: '14px 16px',
      borderRadius: '14px',
      background: SH.surface,
      border: `1px solid ${SH.line}`,
      color: SH.text,
      fontFamily: SH.mono,
      fontSize: '13px',
      overflowX: 'auto',
    }}
  >
    {children}
  </Box>
);

/** Link inside the site. */
export const L: React.FC<{ to: string; children: React.ReactNode }> = ({ to, children }) => (
  <SxLink href={to} sx={linkSx}>
    {children}
  </SxLink>
);

/** Link to another site. */
export const A: React.FC<{ href: string; children: React.ReactNode }> = ({ href, children }) => (
  <Box component="a" href={href} target="_blank" rel="noopener noreferrer" sx={linkSx}>
    {children}
  </Box>
);

export interface LegalPageProps {
  eyebrow: string;
  title: string;
  headingId: string;
  /** Show "Last updated: ..." under the title: `true` for the site-wide date, or this page's own date. */
  updated?: boolean | string;
  children: React.ReactNode;
}

export const LegalPage: React.FC<LegalPageProps> = ({
  eyebrow,
  title,
  headingId,
  updated = false,
  children,
}) => (
  <Box component="section" aria-labelledby={headingId} sx={{ pt: { xs: '44px', sm: '64px' } }}>
    <Box sx={{ ...wrapSx, maxWidth: 760 }}>
      <Box sx={eyebrowSx}>{eyebrow}</Box>
      <Box
        component="h1"
        id={headingId}
        sx={{
          fontSize: 'clamp(32px, 5vw, 48px)',
          lineHeight: 1.05,
          letterSpacing: '-0.045em',
          fontWeight: 800,
          m: 0,
          mb: '16px',
          color: SH.text,
        }}
      >
        {title}
      </Box>
      {updated && <P>Last updated: {typeof updated === 'string' ? updated : LAST_UPDATED}</P>}
      {children}
    </Box>
  </Box>
);
