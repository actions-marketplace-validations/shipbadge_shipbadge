'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Box } from '@mui/material';

import { SH } from '@/lib/ui/theme/tokens';
import { btnGhostSx, h2Sx, wrapSx } from '@/lib/ui/theme/styles';

/** localStorage key that remembers the answer, so the thanks shows on return. Holds only "team" or "no". */
export const INTEREST_STORAGE_KEY = 'shipbadge:team-interest';
/** Same-origin endpoint that adds one to an anonymous daily count. */
export const INTEREST_ENDPOINT = '/api/interest';

type Choice = 'team' | 'no';
type Phase = 'idle' | 'sending' | 'thanks' | 'failed';

/**
 * A single honest question near the end of the landing page. Nothing is for sale and nothing is
 * collected: an answer adds one to a daily total (no email, no tracking). The page cannot tell
 * whether an answer was counted (a repeat from the same visitor or network is not), so it only
 * says thanks.
 */
export const TeamInterest: React.FC = () => {
  const [phase, setPhase] = useState<Phase>('idle');
  const status = useRef<HTMLDivElement>(null);
  const answered = useRef(false);

  // Read after mount so the server and first client render match. Set from a microtask: an
  // effect should not set state synchronously.
  useEffect(() => {
    let remembered = false;
    try {
      remembered = window.localStorage.getItem(INTEREST_STORAGE_KEY) !== null;
    } catch {
      /* storage blocked: the buttons simply show */
    }
    if (!remembered) return;
    let live = true;
    void Promise.resolve().then(() => live && setPhase('thanks'));
    return () => {
      live = false;
    };
  }, []);

  // After an answer the buttons disappear: move focus to the message so it is read out and
  // keyboard focus is not lost.
  useEffect(() => {
    if (answered.current && (phase === 'thanks' || phase === 'failed')) status.current?.focus();
  }, [phase]);

  async function answer(choice: Choice) {
    answered.current = true;
    setPhase('sending');
    try {
      const res = await fetch(INTEREST_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ choice }),
      });
      if (!res.ok) throw new Error('not sent');
      try {
        window.localStorage.setItem(INTEREST_STORAGE_KEY, choice);
      } catch {
        /* storage blocked: thanks shows for this visit only */
      }
      setPhase('thanks');
    } catch {
      setPhase('failed');
    }
  }

  const message =
    phase === 'thanks'
      ? 'Thanks! No email, no tracking.'
      : phase === 'failed'
        ? 'That could not be sent right now. You can try again later.'
        : '';

  return (
    <Box component="section" id="team-interest" aria-labelledby="team-interest-heading" sx={wrapSx}>
      <Box
        sx={{
          maxWidth: 760,
          mx: 'auto',
          my: { xs: '40px', sm: '64px' },
          px: { xs: '18px', sm: '28px' },
          py: { xs: '26px', sm: '34px' },
          borderRadius: '22px',
          background: SH.surface,
          border: `1px solid ${SH.line2}`,
        }}
      >
        <Box
          component="h2"
          id="team-interest-heading"
          sx={{ ...h2Sx, fontSize: { xs: '22px', sm: '26px' }, m: 0, mb: '10px' }}
        >
          Would your team use more?
        </Box>
        <Box
          component="p"
          sx={{ m: 0, mb: '18px', color: SH.muted, fontSize: '15px', lineHeight: 1.6 }}
        >
          Shipbadge is free. A team tier (shared history, scheduled scans, private reports) is on
          the roadmap. It is not available and nothing is for sale. Would your team use it?
        </Box>
        {phase !== 'thanks' && (
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
            {(
              [
                ['team', "Yes, I'd use it"],
                ['no', 'Not for us'],
              ] as const
            ).map(([choice, label]) => (
              <Box
                component="button"
                type="button"
                key={choice}
                onClick={() => void answer(choice)}
                disabled={phase === 'sending'}
                sx={{ ...btnGhostSx, minHeight: 44, minWidth: 44, fontSize: '14px' }}
              >
                {label}
              </Box>
            ))}
          </Box>
        )}
        {/* Always in the page, so a screen reader announces the text when it appears. */}
        <Box
          ref={status}
          role="status"
          aria-live="polite"
          tabIndex={-1}
          sx={{
            mt: message ? '12px' : 0,
            color: phase === 'thanks' ? SH.text : SH.muted,
            fontSize: phase === 'thanks' ? '15px' : '13px',
            fontWeight: phase === 'thanks' ? 600 : 400,
            outline: 'none',
          }}
        >
          {message}
        </Box>
      </Box>
    </Box>
  );
};
