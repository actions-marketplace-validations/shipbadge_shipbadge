'use client';

import React from 'react';
import { Box } from '@mui/material';
import { SH } from '@/lib/ui/theme/tokens';
import { btnMintSx } from '@/lib/ui/theme/styles';
import { EXAMPLE_TARGETS } from '@/lib/ui/siteConfig';

export const SCAN_INPUT_ID = 'dl-scan-url';
const ERROR_ID = 'dl-scan-error';

function prefersReducedMotion(): boolean {
  return Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
}

/**
 * Scroll to the top and focus the page's scan input.
 * Returns false when the current page has no scan input.
 */
export function focusScanInput(): boolean {
  const input = document.getElementById(SCAN_INPUT_ID);
  if (!input) return false;
  const smooth = !prefersReducedMotion();
  window.scrollTo({ top: 0, behavior: smooth ? 'smooth' : 'auto' });
  window.setTimeout(() => input.focus({ preventScroll: true }), smooth ? 400 : 0);
  return true;
}

export interface ScanBarProps {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  buttonLabel: string;
  busy?: boolean;
  busyLabel?: string;
  error?: string | null;
  placeholder?: string;
}

/** URL input + submit button styled as the redesign's "scanbar". */
export const ScanBar: React.FC<ScanBarProps> = ({
  value,
  onChange,
  onSubmit,
  buttonLabel,
  busy = false,
  busyLabel = 'Scanning…',
  error,
  placeholder = 'https://your-app.com',
}) => (
  <Box sx={{ width: 'min(700px, 100%)', mx: 'auto' }}>
    <Box
      component="form"
      noValidate
      onSubmit={(e: React.FormEvent) => {
        e.preventDefault();
        if (!busy) onSubmit();
      }}
      sx={{
        display: 'flex',
        flexDirection: { xs: 'column', sm: 'row' },
        gap: '8px',
        p: '8px',
        background: SH.surface,
        border: `1px solid ${error ? SH.crit : SH.line2}`,
        borderRadius: { xs: '16px', sm: '18px' },
        boxShadow: '0 24px 60px rgba(0,0,0,.45), 0 0 0 6px rgba(62,224,176,.04)',
        '&:focus-within': {
          borderColor: error ? SH.crit : 'rgba(62,224,176,.55)',
          boxShadow: '0 24px 60px rgba(0,0,0,.45), 0 0 0 6px rgba(62,224,176,.1)',
        },
      }}
    >
      <Box
        component="label"
        htmlFor={SCAN_INPUT_ID}
        sx={{
          position: 'absolute',
          width: '1px',
          height: '1px',
          m: '-1px',
          p: 0,
          overflow: 'hidden',
          clip: 'rect(0 0 0 0)',
          whiteSpace: 'nowrap',
        }}
      >
        Website URL to scan
      </Box>
      <Box
        component="input"
        id={SCAN_INPUT_ID}
        type="text"
        inputMode="url"
        autoComplete="url"
        autoCapitalize="none"
        spellCheck={false}
        placeholder={placeholder}
        value={value}
        disabled={busy}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? ERROR_ID : undefined}
        onChange={(e: React.ChangeEvent<HTMLInputElement>) => onChange(e.target.value)}
        sx={{
          flex: 1,
          minWidth: 0,
          minHeight: 44,
          background: 'transparent',
          border: 0,
          outline: 0,
          color: SH.text,
          fontFamily: SH.mono,
          fontSize: '15px',
          px: '14px',
          py: '12px',
          '&::placeholder': { color: SH.faint, opacity: 1 },
          '&:focus-visible': { outline: 'none' },
          '&:disabled': { opacity: 0.7 },
        }}
      />
      <Box
        component="button"
        type="submit"
        disabled={busy}
        sx={{
          ...btnMintSx,
          px: '24px',
          py: '13px',
          fontSize: '15px',
          width: { xs: '100%', sm: 'auto' },
        }}
      >
        {busy ? busyLabel : buttonLabel}
      </Box>
    </Box>
    {error && (
      <Box
        id={ERROR_ID}
        role="alert"
        sx={{ mt: '10px', fontSize: '13.5px', color: SH.crit, textAlign: 'center' }}
      >
        {error}
      </Box>
    )}
  </Box>
);

/** "✓ No signup · ✓ Read-only, passive checks" row. Empty items (unset config copy) are skipped. */
export const CheckRow: React.FC<{ items: Array<string | null | undefined> }> = ({ items }) => (
  <Box
    component="ul"
    sx={{
      display: 'flex',
      gap: '10px 22px',
      justifyContent: 'center',
      flexWrap: 'wrap',
      mt: '18px',
      mb: 0,
      p: 0,
      listStyle: 'none',
      fontSize: '13px',
      color: SH.muted,
    }}
  >
    {items
      .filter((item): item is string => Boolean(item))
      .map((item) => (
        <Box
          component="li"
          key={item}
          sx={{ '&::before': { content: '"✓"', color: SH.mint, mr: '7px', fontWeight: 800 } }}
        >
          {item}
        </Box>
      ))}
  </Box>
);

export interface ExampleTargetsRowProps {
  onSelect: (url: string) => void;
  disabled?: boolean;
}

/** 1-click example targets under the scan bar so visitors can see real findings immediately. */
export const ExampleTargetsRow: React.FC<ExampleTargetsRowProps> = ({
  onSelect,
  disabled = false,
}) => (
  <Box
    data-testid="example-targets"
    sx={{
      display: 'flex',
      flexWrap: 'wrap',
      justifyContent: 'center',
      alignItems: 'center',
      gap: '8px',
      mt: '16px',
      maxWidth: '100%',
    }}
  >
    <Box component="span" sx={{ fontSize: '12.5px', color: SH.faint, mr: '2px' }}>
      Try an example:
    </Box>
    {EXAMPLE_TARGETS.map((ex) => (
      <Box
        component="button"
        type="button"
        key={ex.url}
        disabled={disabled}
        onClick={() => onSelect(ex.url)}
        aria-label={`Scan example ${ex.label} (${ex.hint})`}
        sx={{
          display: 'inline-flex',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '5px',
          maxWidth: '100%',
          minHeight: 44,
          px: '11px',
          py: '5px',
          borderRadius: '999px',
          background: SH.surface,
          border: `1px solid ${SH.line2}`,
          color: SH.text,
          fontFamily: SH.font,
          fontSize: '12px',
          cursor: disabled ? 'default' : 'pointer',
          whiteSpace: 'normal',
          textAlign: 'left',
          transition: 'border-color .15s ease, background .15s ease',
          '&:hover:not(:disabled)': {
            borderColor: SH.mintBorder,
            background: SH.bg2,
          },
          '&:disabled': {
            opacity: 0.6,
          },
        }}
      >
        <Box component="span" sx={{ fontFamily: SH.mono, fontWeight: 600 }}>
          {ex.label}
        </Box>
        <Box component="span" sx={{ color: SH.muted, fontSize: '12.5px' }}>
          · {ex.hint}
        </Box>
      </Box>
    ))}
  </Box>
);
