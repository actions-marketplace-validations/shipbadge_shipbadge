'use client';

import React from 'react';
import { Box } from '@mui/material';
import type { BoxProps } from '@mui/material';
import NextLink from 'next/link';

/**
 * A client-side-navigating link that takes `sx`. Server components can't pass `NextLink` itself to
 * `Box component=...` (a function can't cross the server-client boundary), so they use this.
 */
export const SxLink: React.FC<Omit<BoxProps<'a'>, 'component'> & { href: string }> = (props) => (
  <Box component={NextLink} {...props} />
);
