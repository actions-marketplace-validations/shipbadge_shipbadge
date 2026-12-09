/**
 * Deploylens design tokens (dark navy + mint). The only place raw colour
 * values for the site pages live — components import
 * `SH` instead of hard-coding hex values.
 */
export const SH = {
  bg: '#070b12',
  bg2: '#0b111d',
  surface: '#101828',
  surface2: '#16213a',
  surface3: '#1c2a47',
  codeBg: '#060a11',
  navBg: 'rgba(7, 11, 18, 0.78)',
  line: 'rgba(160, 180, 210, 0.12)',
  line2: 'rgba(160, 180, 210, 0.22)',

  text: '#edf2f8',
  muted: '#8d99ae',
  /** Lifted from the mockup's #5f6b80 so small print keeps 4.5:1 contrast on bg and surface. */
  faint: '#75829a',
  code: '#c9d4e6',
  codeComment: '#6b7a96',

  mint: '#3ee0b0',
  /** `mint` as an `r, g, b` triple, for `rgba(var(--…-rgb), a)` consumers. */
  mintRgb: '62, 224, 176',
  mint2: '#8af3d3',
  mintDim: 'rgba(62, 224, 176, 0.12)',
  mintGlow: 'rgba(62, 224, 176, 0.35)',
  mintBorder: 'rgba(62, 224, 176, 0.5)',
  onMint: '#04120d',
  sky: '#7cc4ff',
  sand: '#ffd48a',

  crit: '#ff4d5a',
  critDim: 'rgba(255, 77, 90, 0.14)',
  high: '#ffb020',
  highDim: 'rgba(255, 176, 32, 0.14)',
  highBorder: 'rgba(255, 176, 32, 0.3)',
  med: '#f5d142',
  medDim: 'rgba(245, 209, 66, 0.12)',
  low: '#6ea8ff',
  lowDim: 'rgba(110, 168, 255, 0.14)',
  violet: '#a78bfa',
  violetDim: 'rgba(167, 139, 250, 0.14)',
  violetBorder: 'rgba(167, 139, 250, 0.28)',

  font: '"Inter", "Segoe UI", ui-sans-serif, system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif',
  mono: 'ui-monospace, "SF Mono", "Cascadia Code", Menlo, Consolas, monospace',

  /** Content width used by every section. */
  wrap: 'min(1140px, calc(100% - 40px))',
  gradientText: 'linear-gradient(90deg, #3ee0b0, #7cc4ff)',
} as const;

export type SiteTone = 'crit' | 'high' | 'med' | 'low' | 'violet' | 'mint' | 'muted';

/** Foreground / background pair for pills, tags and badges. */
export const TONES: Record<SiteTone, { fg: string; bg: string }> = {
  crit: { fg: SH.crit, bg: SH.critDim },
  high: { fg: SH.high, bg: SH.highDim },
  med: { fg: SH.med, bg: SH.medDim },
  low: { fg: SH.low, bg: SH.lowDim },
  violet: { fg: SH.violet, bg: SH.violetDim },
  mint: { fg: SH.mint, bg: SH.mintDim },
  muted: { fg: SH.muted, bg: SH.line },
};
