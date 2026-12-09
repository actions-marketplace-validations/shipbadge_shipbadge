import { SH } from '@/lib/ui/theme/tokens';

/** Text-link look shared by the top nav and the slide-out menu. */
export const navLinkSx = {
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

/** Round 44px icon-only button (menu open and close). */
export const iconButtonSx = {
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  width: 44,
  height: 44,
  p: 0,
  border: 0,
  borderRadius: '50%',
  background: 'transparent',
  color: SH.text,
  cursor: 'pointer',
  '&:hover': { background: 'rgba(255,255,255,.08)' },
} as const;
