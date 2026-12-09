'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Box } from '@mui/material';
import CheckIcon from '@mui/icons-material/Check';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutlined';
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
      <CheckIcon aria-hidden="true" sx={{ fontSize: compact ? 14 : 15, color: SH.mint }} />
    ) : state === 'failed' ? (
      <ErrorOutlineIcon aria-hidden="true" sx={{ fontSize: compact ? 14 : 15, color: SH.crit }} />
    ) : (
      <ContentCopyIcon aria-hidden="true" sx={{ fontSize: compact ? 14 : 15 }} />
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
        data-copied={state === 'copied' ? '' : undefined}
        data-failed={state === 'failed' ? '' : undefined}
        onClick={() => void handleCopy()}
        sx={{
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center',
          gap: '7px',
          minInlineSize: 36,
          minBlockSize: compact ? 32 : 40,
          '@media (pointer: coarse)': { minBlockSize: 44 },
          px: compact ? '10px' : '14px',
          py: compact ? '4px' : '8px',
          borderRadius: compact ? '8px' : '11px',
          border: `1px solid ${borderColor}`,
          background: accent ? SH.mintDim : SH.surface2,
          color: accent ? SH.mint : SH.text,
          fontFamily: compact ? SH.mono : SH.font,
          fontSize: compact ? '12px' : '13px',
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
        <span>{label}</span>
      </Box>
      <Box
        component="span"
        role="status"
        sx={{
          position: 'absolute',
          ...(compact
            ? {
                insetInlineEnd: 'calc(100% + 8px)',
                insetBlockStart: '50%',
                transform: 'translateY(-50%)',
              }
            : {
                insetBlockEnd: 'calc(100% + 6px)',
                insetInlineEnd: 0,
              }),
          zIndex: 5,
          px: '8px',
          py: '3px',
          borderRadius: '6px',
          background: SH.bg2,
          border: `1px solid ${state === 'failed' ? SH.crit : SH.mintBorder}`,
          fontSize: '11.5px',
          fontWeight: 600,
          fontFamily: SH.font,
          color: state === 'failed' ? SH.crit : SH.mint,
          opacity: statusMessage ? 1 : 0,
          transition: 'opacity .15s',
          '@media (prefers-reduced-motion: reduce)': { transition: 'none' },
          pointerEvents: 'none',
          whiteSpace: 'nowrap',
        }}
      >
        {statusMessage}
      </Box>
    </Box>
  );
};
