'use client';

import React from 'react';
import { Box } from '@mui/material';
import { SH, TONES } from '@/lib/ui/theme/tokens';
import { eyebrowSx, h2Sx } from '@/lib/ui/theme/styles';
import { Section } from '@/components/landing/common';
import { P256_BAND_COPY, SOURCE_LINKS } from '@/lib/ui/content';

/**
 * Dated, sourced facts only. CA/B Forum Ballot SC-081v3 sets the maximum TLS
 * certificate lifetime to 200 days from 15 March 2026 and 47 days from
 * 15 March 2029. NIST IR 8547 (initial public draft) proposes disallowing
 * quantum-vulnerable algorithms such as RSA and ECC after 2035.
 */
const FACTS = [
  { value: '47 days', label: 'max cert life from Mar 2029' },
  { value: '200 days', label: 'max cert life since Mar 2026' },
  { value: '2035', label: 'NIST draft cut-off for RSA/ECC' },
];

const SOURCES = [
  {
    label: 'CA/B Forum Ballot SC-081v3',
    href: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  { label: 'NIST IR 8547 (draft)', href: 'https://csrc.nist.gov/pubs/ir/8547/ipd' },
  SOURCE_LINKS.nsaAdvisory,
  SOURCE_LINKS.chromeP256,
];

const PqGlyph: React.FC<{ ok: boolean }> = ({ ok }) => (
  <svg
    viewBox="0 0 24 24"
    width="24"
    height="24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
    focusable="false"
  >
    <path d="M12 3 4 6.5v5.6c0 4.8 3.2 8 8 9.4 4.8-1.4 8-4.6 8-9.4V6.5L12 3z" />
    {ok ? <path d="m8.8 12 2.3 2.3 4.2-4.6" /> : <path d="m9.5 9.5 5 5m0-5-5 5" />}
  </svg>
);

const SampleBadge: React.FC<{ ok: boolean; title: string; detail: string; tag: string }> = ({
  ok,
  title,
  detail,
  tag,
}) => {
  const tone = ok ? TONES.mint : TONES.crit;
  return (
    <Box
      component="li"
      sx={{
        display: 'flex',
        alignItems: 'center',
        gap: '16px',
        px: '20px',
        py: '18px',
        borderRadius: '16px',
        background: 'rgba(7,11,18,.7)',
        border: `1px solid ${SH.line2}`,
      }}
    >
      <Box
        sx={{
          width: 46,
          height: 46,
          borderRadius: '13px',
          display: 'grid',
          placeItems: 'center',
          flexShrink: 0,
          background: tone.bg,
          color: tone.fg,
        }}
      >
        <PqGlyph ok={ok} />
      </Box>
      <Box sx={{ minWidth: 0 }}>
        <Box
          component="strong"
          sx={{ display: 'block', fontSize: '16px', letterSpacing: '-0.02em' }}
        >
          {title}
        </Box>
        <Box component="code" sx={{ fontFamily: SH.mono, fontSize: '12px', color: SH.muted }}>
          {detail}
        </Box>
      </Box>
      <Box
        component="span"
        sx={{
          ml: 'auto',
          fontSize: '12px',
          fontWeight: 800,
          letterSpacing: '0.08em',
          textTransform: 'uppercase',
          px: '9px',
          py: '4px',
          borderRadius: '7px',
          background: tone.bg,
          color: tone.fg,
        }}
      >
        {tag}
      </Box>
    </Box>
  );
};

export const QuantumSection: React.FC = () => (
  <Section id="quantum" sx={{ pt: '30px', pb: 0 }}>
    <Box
      sx={{
        position: 'relative',
        overflow: 'hidden',
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1.1fr .9fr' },
        gap: '36px',
        alignItems: 'center',
        p: { xs: '26px 20px', sm: '44px' },
        borderRadius: '24px',
        border: `1px solid ${SH.violetBorder}`,
        background: `radial-gradient(ellipse 60% 100% at 100% 50%, rgba(167,139,250,.16), transparent 60%), linear-gradient(180deg, ${SH.surface}, ${SH.bg2})`,
        '& > *': { minWidth: 0 },
      }}
    >
      <Box>
        <Box sx={{ ...eyebrowSx, color: SH.violet }}>Is your site quantum-safe?</Box>
        <Box
          component="h2"
          id="quantum-heading"
          sx={{ ...h2Sx, fontSize: 'clamp(26px, 3.4vw, 36px)' }}
        >
          One badge. The upgrade every site will need.
        </Box>
        <Box
          component="p"
          sx={{ color: SH.muted, mt: '14px', mb: 0, fontSize: '16px', maxWidth: '48ch' }}
        >
          Quantum computers are expected to break today&apos;s public-key encryption eventually.
          Major browsers already offer hybrid post-quantum key exchange; many servers don&apos;t
          yet. We check whether your server negotiates it, and whether your certificates are ready
          for shorter lifetimes.
        </Box>
        <Box
          component="p"
          sx={{
            color: SH.text,
            mt: '16px',
            mb: 0,
            fontSize: '16px',
            maxWidth: '52ch',
            fontWeight: 550,
          }}
        >
          {P256_BAND_COPY}
        </Box>
        <Box
          component="p"
          sx={{ color: SH.muted, mt: '12px', mb: 0, fontSize: '15px', maxWidth: '52ch' }}
        >
          A code audit, such as{' '}
          <Box
            component="a"
            href={SOURCE_LINKS.grokBuildPqc.href}
            target="_blank"
            rel="noopener noreferrer"
            sx={{ color: SH.mint, textDecoration: 'underline', textUnderlineOffset: '2px' }}
          >
            Grok Build&apos;s Post-Quantum Upgrade Project
          </Box>
          , can fix what&apos;s in your repo. Deploylens verifies what&apos;s actually deployed: no
          repo access needed.
        </Box>
        <Box
          component="dl"
          sx={{ display: 'flex', gap: '26px', mt: '24px', mb: 0, flexWrap: 'wrap' }}
        >
          {FACTS.map((f) => (
            <Box
              key={f.value}
              sx={{ display: 'flex', flexDirection: 'column-reverse', maxWidth: '17ch' }}
            >
              <Box component="dt" sx={{ fontSize: '12.5px', color: SH.muted }}>
                {f.label}
              </Box>
              <Box
                component="dd"
                sx={{ m: 0, fontSize: '28px', fontWeight: 700, letterSpacing: '-0.03em' }}
              >
                {f.value}
              </Box>
            </Box>
          ))}
        </Box>
        <Box component="p" sx={{ fontSize: '12.5px', color: SH.faint, mt: '14px', mb: 0 }}>
          Sources:{' '}
          {SOURCES.map((s, i) => (
            <React.Fragment key={s.href}>
              {i > 0 && ', '}
              <Box
                component="a"
                href={s.href}
                target="_blank"
                rel="noopener noreferrer"
                sx={{ color: 'inherit', textDecoration: 'underline', textUnderlineOffset: '2px' }}
              >
                {s.label}
              </Box>
            </React.Fragment>
          ))}
          .
        </Box>
      </Box>
      <Box>
        <Box
          component="ul"
          aria-label="Sample badges"
          sx={{ display: 'grid', gap: '14px', m: 0, p: 0, listStyle: 'none' }}
        >
          <SampleBadge ok title="Quantum-safe" detail="X25519MLKEM768 offered" tag="Pass" />
          <SampleBadge
            ok={false}
            title="Not quantum-safe yet"
            detail="classical key exchange only"
            tag="Fix"
          />
        </Box>
        <Box component="p" sx={{ fontSize: '12.5px', color: SH.faint, mt: '14px', mb: 0 }}>
          Sample badges. The result depends on your hosting setup; turning it on is often a single
          setting at your CDN or host.
        </Box>
      </Box>
    </Box>
  </Section>
);
