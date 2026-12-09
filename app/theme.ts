'use client';

import { createTheme } from '@mui/material/styles';
import { SH } from '@/lib/ui/theme/tokens';

const theme = createTheme({
  cssVariables: true,
  palette: {
    mode: 'dark',
    primary: { main: SH.mint },
    background: { default: SH.bg, paper: SH.surface },
    text: { primary: SH.text, secondary: SH.muted },
  },
  typography: { fontFamily: SH.font },
});

export default theme;
