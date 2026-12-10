'use client';

import React, { useEffect, useState } from 'react';
import { Box } from '@mui/material';

import { SH } from '@/lib/ui/theme/tokens';
import { btnGhostSx, h2Sx, wrapSx } from '@/lib/ui/theme/styles';

/** localStorage key that remembers the click, so the thanks shows on return. Holds only "1". */
export const INTEREST_STORAGE_KEY = 'shipbadge:team-interest';
/** Same-origin endpoint that adds one to an anonymous daily count. */
export const INTEREST_ENDPOINT = '/api/interest';

type Phase = 'idle' | 'sending' | 'thanks' | 'failed';

/**
 * A single honest question near the end of the landing page. Nothing is for sale and nothing is
 * collected: the click adds one to an anonymous daily count (no email, no tracking).
 */
export const TeamInterest: React.FC = () => {
  const [phase, setPhase] = useState<Phase>('idle');

  // Read after mount so the server and first client render match. Set from a microtask: an
  // effect should not set state synchronously.
  useEffect(() => {
    let remembered = false;
    try {
      remembered = window.localStorage.getItem(INTEREST_STORAGE_KEY) === '1';
    } catch {
      /* storage blocked: the button simply shows */
    }
    if (!remembered) return;
    let live = true;
    void Promise.resolve().then(() => live && setPhase('thanks'));
    return () => {
      live = false;
    };
  }, []);

  async function onClick() {
    setPhase('sending');
    try {
      const res = await fetch(INTEREST_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ choice: 'team' }),
      });
      if (!res.ok) throw new Error('not counted');
      try {
        window.localStorage.setItem(INTEREST_STORAGE_KEY, '1');
      } catch {
        /* storage blocked: thanks shows for this visit only */
      }
      setPhase('thanks');
    } catch {
      setPhase('failed');
    }
  }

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
        {phase === 'thanks' ? (
          <Box role="status" sx={{ color: SH.text, fontSize: '15px', fontWeight: 600 }}>
            Thanks, counted. No email, no tracking.
          </Box>
        ) : (
          <>
            <Box
              component="button"
              type="button"
              onClick={() => void onClick()}
              disabled={phase === 'sending'}
              sx={{ ...btnGhostSx, minHeight: 44, minWidth: 44, fontSize: '14px' }}
            >
              Yes, I&apos;d use it
            </Box>
            {phase === 'failed' && (
              <Box role="status" sx={{ mt: '10px', color: SH.muted, fontSize: '13px' }}>
                That could not be counted right now. You can try again later.
              </Box>
            )}
          </>
        )}
      </Box>
    </Box>
  );
};
