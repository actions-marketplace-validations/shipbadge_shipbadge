'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Box } from '@mui/material';
import { Icon } from '@/components/Icon';
import { SH } from '@/lib/ui/theme/tokens';

export interface CopyButtonProps {
  /** Exact text (or lazy getter) copied to the clipboard on click. */
  text: string | (() => string);
  /** Visible button text — also serves as the button's accessible name. */
  label: string;
  /** Emphasize primary report actions with the mint border/accent. */
  accent?: boolean;
  /** Compact variant for code-block headers. */
  compact?: boolean;
}

type CopyState = 'idle' | 'copied' | 'failed';

// Page-wide tracker so VoiceOver re-announces identical repeated status messages.
let lastAnnouncement = '';

function nextAnnouncement(base: string): string {
  const msg = base === lastAnnouncement ? `${base}\u00A0` : base;
  lastAnnouncement = msg;
  return msg;
}

/**
 * Accessible copy button: keeps the button enabled during feedback (so focus is never dropped and
 * retries stay immediate) and announces outcomes via a sibling `role="status"` live region.
 */
export const CopyButton: React.FC<CopyButtonProps> = ({
  text,
  label,
  accent = false,
  compact = false,
}) => {
  const [state, setState] = useState<CopyState>('idle');
  const [statusMessage, setStatusMessage] = useState('');
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const handleCopy = async () => {
    const value = typeof text === 'function' ? text() : text;
    if (!value) return;
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);

    let ok = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch {
      ok = false;
    }

    setState(ok ? 'copied' : 'failed');
    setStatusMessage(nextAnnouncement(ok ? 'Copied' : 'Copy failed'));

    timerRef.current = window.setTimeout(() => {
      setState('idle');
      setStatusMessage('');
      timerRef.current = null;
    }, 2200);
  };

  const icon =
    state === 'copied' ? (
      <Icon name="check" size={compact ? 14 : 15} color={SH.mint} />
    ) : state === 'failed' ? (
      <Icon name="error" size={compact ? 14 : 15} color={SH.crit} />
    ) : (
      <Icon name="copy" size={compact ? 14 : 15} />
    );

  const borderColor =
    state === 'copied'
      ? SH.mintBorder
      : state === 'failed'
        ? SH.crit
        : accent
          ? SH.mintBorder
          : SH.line2;

  return (
    <Box
      component="span"
      sx={{ position: 'relative', display: 'inline-flex', alignItems: 'center' }}
    >
      <Box
        component="button"
        type="button"
        aria-label={label} // the visible label is transparent while "Copied" shows
        data-copied={state === 'copied' ? '' : undefined}
        data-failed={state === 'failed' ? '' : undefined}
        onClick={() => void handleCopy()}
        sx={{
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center',
          gap: '7px',
          minInlineSize: 44,
          minBlockSize: 44,
          px: compact ? '10px' : '14px',
          py: compact ? '4px' : '8px',
          borderRadius: compact ? '8px' : '11px',
          border: `1px solid ${borderColor}`,
          background: accent ? SH.mintDim : SH.surface2,
          color: accent ? SH.mint : SH.text,
          fontFamily: compact ? SH.mono : SH.font,
          fontSize: compact ? '12.5px' : '13px',
          fontWeight: 650,
          cursor: 'pointer',
          whiteSpace: 'nowrap',
          transition: 'border-color .15s, background .15s',
          '@media (prefers-reduced-motion: reduce)': { transition: 'none' },
          '&:hover': {
            borderColor: accent ? SH.mint : SH.faint,
            background: accent ? 'rgba(62,224,176,.18)' : SH.surface3,
          },
          '&:focus-visible': {
            outline: `2px solid ${SH.mint}`,
            outlineOffset: '2px',
          },
        }}
      >
        {icon}
        {/* The label keeps the button's width; the feedback text sits on top of it (no layout jump). */}
        <Box component="span" sx={{ display: 'inline-grid' }}>
          <Box component="span" sx={{ gridArea: '1 / 1', opacity: state === 'idle' ? 1 : 0 }}>
            {label}
          </Box>
          {state !== 'idle' && (
            <Box
              component="span"
              aria-hidden="true"
              sx={{
                gridArea: '1 / 1',
                textAlign: 'center',
                color: state === 'failed' ? SH.crit : SH.mint,
              }}
            >
              {state === 'failed' ? 'Copy failed' : 'Copied'}
            </Box>
          )}
        </Box>
      </Box>
      <Box
        component="span"
        role="status"
        sx={{
          position: 'absolute',
          width: '1px',
          height: '1px',
          overflow: 'hidden',
          clipPath: 'inset(50%)',
          whiteSpace: 'nowrap',
        }}
      >
        {statusMessage}
      </Box>
    </Box>
  );
};
