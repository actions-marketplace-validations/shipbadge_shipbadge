'use client';

import React from 'react';
import { SH } from '@/lib/ui/theme/tokens';

/**
 * Deploylens mark: a lens (ring and highlight) with a small focus dot. Decorative: pair it with the
 * visible "Deploylens" text.
 */
export const Logo: React.FC<{ size?: number; focusDot?: boolean }> = ({
  size = 28,
  focusDot = true,
}) => (
  <svg
    viewBox="0 0 32 32"
    width={size}
    height={size}
    aria-hidden="true"
    focusable="false"
    style={{ filter: `drop-shadow(0 0 10px ${SH.mintGlow})`, flexShrink: 0 }}
  >
    <circle cx="16" cy="16" r="12" fill="none" stroke={SH.mint} strokeWidth="3" />
    <path
      d="M9.5 14.2a7 7 0 0 1 5.2-5.1"
      fill="none"
      stroke={SH.mint2}
      strokeWidth="2"
      strokeLinecap="round"
    />
    {focusDot && <circle cx="16" cy="16" r="3" fill={SH.mint} />}
  </svg>
);
