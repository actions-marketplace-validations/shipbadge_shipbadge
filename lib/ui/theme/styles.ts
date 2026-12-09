import type { SxProps, Theme } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';

/** Shared `sx` fragments for the site pages. Values come from `SH` only. */

export const wrapSx = { width: SH.wrap, mx: 'auto' } as const;

export const sectionSx = {
  py: { xs: '58px', sm: '88px' },
  scrollMarginTop: '70px',
} as const;

export const eyebrowSx = {
  fontSize: '12px',
  fontWeight: 700,
  letterSpacing: '0.14em',
  textTransform: 'uppercase',
  color: SH.mint,
  mb: '12px',
} as const;

export const h2Sx = {
  m: 0,
  fontSize: 'clamp(28px, 4vw, 40px)',
  letterSpacing: '-0.035em',
  lineHeight: 1.1,
  fontWeight: 750,
  maxWidth: '20ch',
  color: SH.text,
} as const;

export const subSx = {
  color: SH.muted,
  fontSize: '17px',
  maxWidth: '52ch',
  mt: '14px',
  mb: 0,
} as const;

const btnBase = {
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: '8px',
  border: 0,
  borderRadius: '11px',
  fontFamily: 'inherit',
  fontWeight: 700,
  fontSize: '14px',
  lineHeight: 1.2,
  px: '18px',
  py: '11px',
  minHeight: 44,
  cursor: 'pointer',
  textDecoration: 'none',
  whiteSpace: 'nowrap',
  transition: 'transform .12s, filter .15s, background .15s',
  '&:active': { transform: 'scale(.98)' },
  '&[aria-disabled="true"], &:disabled': {
    cursor: 'not-allowed',
    opacity: 0.6,
    transform: 'none',
  },
} as const;

export const btnMintSx = {
  ...btnBase,
  background: SH.mint,
  color: SH.onMint,
  boxShadow: `0 0 0 1px rgba(255,255,255,.1) inset, 0 8px 24px rgba(62,224,176,.25)`,
  '&:hover': { filter: 'brightness(1.08)' },
} as const;

export const btnGhostSx = {
  ...btnBase,
  background: 'transparent',
  color: SH.text,
  border: `1px solid ${SH.line2}`,
  '&:hover': { background: SH.surface },
} as const;

export const btnSmSx = { px: '14px', py: '9px', fontSize: '13px' } as const;

export const cardSx = {
  borderRadius: '20px',
  background: SH.surface,
  border: `1px solid ${SH.line}`,
} as const;

export const inlineCodeSx = {
  fontFamily: SH.mono,
  fontSize: '12px',
  color: SH.mint2,
  background: 'rgba(62,224,176,.08)',
  px: '6px',
  py: '1px',
  borderRadius: '5px',
  wordBreak: 'break-word',
} as const;

/** Mint focus ring for everything inside the site shell. */
export const focusRingSx: SxProps<Theme> = {
  '& :focus-visible': {
    outline: `2px solid ${SH.mint}`,
    outlineOffset: '2px',
  },
};
