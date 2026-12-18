'use client';

import React, { useState } from 'react';
import { Box } from '@mui/material';
import NextLink from 'next/link';
import { useRouter } from 'next/navigation';
import { INVALID_URL_MESSAGE, normalizeScanUrl, stashScanHandoff } from '@/lib/ui/scanService';
import { sectionHref } from '@/lib/ui/siteConfig';
import { useFreeScansLabel } from '@/lib/ui/useFreeScansLabel';
import { SH } from '@/lib/ui/theme/tokens';
import { wrapSx } from '@/lib/ui/theme/styles';
import { CheckRow, ExampleTargetsRow, ScanBar } from '@/components/ScanBar';

/** Value tiles under the scan box. Product facts only; no third-party statistics. */
function proofTiles() {
  return [
    { value: '2 scores', label: 'security and AI-ready, from one scan' },
    { value: 'A fix', label: 'for every finding, ready to hand to your agent' },
    { value: 'Free', label: 'no signup, scan straight from your browser' },
  ];
}

export const HeroSection: React.FC = () => {
  const freeScans = useFreeScansLabel();
  const router = useRouter();
  const [url, setUrl] = useState('');
  const [error, setError] = useState<string | null>(null);

  const submit = () => {
    const normalized = normalizeScanUrl(url);
    if (!normalized) {
      setError(INVALID_URL_MESSAGE);
      return;
    }
    stashScanHandoff(normalized);
    router.push('/scan');
  };

  const runExample = (exampleUrl: string) => {
    stashScanHandoff(exampleUrl);
    router.push('/scan');
  };

  return (
    <Box
      component="header"
      id="top"
      sx={{ pt: { xs: '52px', sm: '84px' }, pb: { xs: '24px', sm: '40px' }, textAlign: 'center' }}
    >
      <Box sx={wrapSx}>
        <Box>
          <Box
            component={NextLink}
            href={sectionHref('agents')}
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '9px',
              fontSize: '13px',
              color: SH.muted,
              background: SH.surface,
              border: `1px solid ${SH.line2}`,
              minHeight: 44,
              py: '6px',
              pl: '8px',
              pr: '14px',
              borderRadius: '999px',
              mb: '26px',
              textDecoration: 'none',
              maxWidth: '100%',
              position: 'relative',
              // Invisible hit area so the pill link is at least 44px tall.
              '&::after': { content: '""', position: 'absolute', inset: '-6px 0' },
              '&:hover': { borderColor: SH.mintBorder },
            }}
          >
            <Box
              component="b"
              sx={{
                color: SH.onMint,
                background: SH.mint,
                fontSize: '11px',
                px: '8px',
                py: '2px',
                borderRadius: '999px',
                letterSpacing: '0.04em',
              }}
            >
              FREE
            </Box>
            {'Also a CLI, GitHub Action and MCP server\u00A0→'}
          </Box>
        </Box>

        <Box>
          <Box
            component="h1"
            sx={{
              fontSize: 'clamp(36px, 6.4vw, 68px)',
              lineHeight: 1.02,
              letterSpacing: '-0.05em',
              fontWeight: 800,
              maxWidth: '15ch',
              mx: 'auto',
              mt: 0,
              mb: '20px',
              color: SH.text,
            }}
          >
            Catch what your AI-built app{' '}
            <Box
              component="em"
              sx={{
                fontStyle: 'normal',
                background: SH.gradientText,
                WebkitBackgroundClip: 'text',
                backgroundClip: 'text',
                color: 'transparent',
              }}
            >
              leaks
            </Box>{' '}
            before you ship.
          </Box>
        </Box>

        <Box>
          <Box
            component="p"
            sx={{
              fontSize: 'clamp(16px, 2vw, 19px)',
              color: SH.muted,
              maxWidth: '50ch',
              mx: 'auto',
              mt: 0,
              mb: '34px',
            }}
          >
            Paste a URL to get a free security score and AI-ready score, with a fix for every
            finding. Shipbadge looks for exposed secrets, open .env files, weak headers and
            health-page leaks. No signup. Coding agents can run it before every deploy with{' '}
            <Box component="code" sx={{ fontFamily: SH.mono, fontSize: '0.9em', color: SH.text }}>
              npx shipbadge
            </Box>
            , the GitHub Action or the MCP server.
          </Box>
        </Box>

        <Box>
          <ScanBar
            value={url}
            onChange={(v) => {
              setUrl(v);
              if (error) setError(null);
            }}
            onSubmit={submit}
            buttonLabel="Scan free →"
            error={error}
          />
          <CheckRow items={[freeScans, 'No signup', 'Read-only, passive checks']} />
          <ExampleTargetsRow onSelect={runExample} />
        </Box>

        <Box>
          <Box
            component="ul"
            sx={{
              m: 0,
              mt: '46px',
              mx: 'auto',
              p: 0,
              listStyle: 'none',
              maxWidth: 760,
              display: 'grid',
              gridTemplateColumns: 'repeat(3, 1fr)',
              gap: '1px',
              background: SH.line,
              border: `1px solid ${SH.line}`,
              borderRadius: '16px',
              overflow: 'hidden',
            }}
          >
            {proofTiles().map((t) => (
              <Box component="li" key={t.value} sx={{ background: SH.bg2, px: '14px', py: '18px' }}>
                <Box
                  component="strong"
                  sx={{
                    display: 'block',
                    fontSize: { xs: '20px', sm: '26px' },
                    letterSpacing: '-0.03em',
                    color: SH.text,
                  }}
                >
                  {t.value}
                </Box>
                <Box component="span" sx={{ fontSize: '12.5px', color: SH.muted }}>
                  {t.label}
                </Box>
              </Box>
            ))}
          </Box>
        </Box>
      </Box>
    </Box>
  );
};
