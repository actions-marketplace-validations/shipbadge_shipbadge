'use client';

import React, { useEffect, useState } from 'react';
import { Box } from '@mui/material';
import { useReducedMotion } from '@/lib/ui/useReducedMotion';
import { gradeColor, gradeLabel, scoreToGrade } from '@/lib/ui/grade';
import { SH } from '@/lib/ui/theme/tokens';
import { btnMintSx, eyebrowSx, h2Sx, subSx } from '@/lib/ui/theme/styles';
import {
  FindingCard,
  FindingList,
  ReportFrame,
  SampleTag,
  ScoreHeader,
  ScoreRing,
  SeverityCounts,
  withInlineCode,
} from '@/components/reportParts';
import { Section } from '@/components/landing/common';
import { SAMPLE_RESULT, SCAN_CHECKS, sampleSeverityCounts } from '@/lib/ui/content';

export const CHECK_STEP_MS = 330;
const SETTLE_MS = 300;

const CHECKLIST = [
  'Exposed API keys and tokens in public JavaScript',
  'Reachable .env files and leaky health pages',
  'Missing security headers and permissive CORS',
  'Post-quantum TLS and certificate expiry, lifetime and auto-renewal',
];

const checkIconSvg =
  "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 20 20'%3E%3Cpath d='M5 10.5l3.2 3.2L15 7' fill='none' stroke='%233ee0b0' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E\")";

const host = new URL(SAMPLE_RESULT.url).host;

const Scanning: React.FC<{ step: number }> = ({ step }) => (
  <Box sx={{ pt: '10px', pb: '6px' }} role="status" aria-live="polite">
    <Box
      component="h3"
      sx={{ fontSize: '15px', m: 0, mb: '16px', color: SH.muted, fontWeight: 600 }}
    >
      Scanning {host}…
    </Box>
    <Box
      sx={{ height: 6, borderRadius: '99px', background: SH.bg2, overflow: 'hidden', mb: '20px' }}
    >
      <Box
        sx={{
          height: '100%',
          width: `${(step / SCAN_CHECKS.length) * 100}%`,
          background: SH.gradientText,
          borderRadius: '99px',
          transition: 'width .35s ease',
        }}
      />
    </Box>
    <Box
      component="ul"
      sx={{
        display: 'grid',
        gap: '9px',
        fontFamily: SH.mono,
        fontSize: '13px',
        m: 0,
        p: 0,
        listStyle: 'none',
      }}
    >
      {SCAN_CHECKS.map((c, i) => {
        const done = i < step;
        return (
          <Box
            component="li"
            key={c}
            data-done={done}
            sx={{
              display: 'flex',
              gap: '10px',
              color: done ? SH.text : SH.faint,
              transition: 'color .3s',
              '&::before': {
                content: done ? '"✓"' : '"○"',
                width: 14,
                color: done ? SH.mint : 'inherit',
              },
            }}
          >
            {c}
          </Box>
        );
      })}
    </Box>
  </Box>
);

const SampleResult: React.FC<{ animate: boolean }> = ({ animate }) => {
  const grade = scoreToGrade(SAMPLE_RESULT.score);
  return (
    <>
      <ScoreHeader
        ring={
          <ScoreRing
            score={SAMPLE_RESULT.score}
            color={gradeColor(grade)}
            sample
            animate={animate}
          />
        }
      >
        <Box
          component="h3"
          sx={{ m: 0, fontSize: '22px', letterSpacing: '-0.03em', color: SH.text }}
        >
          Grade {grade} · {gradeLabel(grade)}
        </Box>
        <Box component="p" sx={{ fontSize: '14px', color: SH.muted, mt: '4px', mb: '12px' }}>
          Sample scan of a made-up app, not a real site.
        </Box>
        <SeverityCounts counts={sampleSeverityCounts()} />
      </ScoreHeader>
      <FindingList label="Sample findings">
        {SAMPLE_RESULT.findings.map((f, i) => (
          <FindingCard
            key={f.title}
            kind={f.kind}
            title={f.title}
            fix={f.fix}
            sx={
              animate
                ? {
                    animation: 'dlFindingIn .4s ease both',
                    animationDelay: `${0.25 + i * 0.08}s`,
                    '@keyframes dlFindingIn': {
                      from: { opacity: 0, transform: 'translateY(10px)' },
                    },
                    '@media (prefers-reduced-motion: reduce)': { animation: 'none' },
                  }
                : undefined
            }
          >
            {withInlineCode(f.body)}
          </FindingCard>
        ))}
      </FindingList>
    </>
  );
};

export const SampleResultSection: React.FC = () => {
  const reduce = useReducedMotion();
  /** null = showing the finished sample; 0..N = replay in progress. */
  const [step, setStep] = useState<number | null>(null);
  const [runs, setRuns] = useState(0);

  useEffect(() => {
    if (step === null) return;
    const finished = step >= SCAN_CHECKS.length;
    const t = window.setTimeout(
      () => {
        if (finished) {
          setStep(null);
          setRuns((r) => r + 1);
        } else {
          setStep(step + 1);
        }
      },
      finished ? SETTLE_MS : CHECK_STEP_MS,
    );
    return () => window.clearTimeout(t);
  }, [step]);

  const replay = () => {
    if (step !== null) return;
    if (reduce) {
      setRuns((r) => r + 1);
      return;
    }
    setStep(0);
  };

  return (
    <Section
      id="result"
      sx={{ pt: '20px' }}
      innerSx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '.8fr 1.2fr' },
        gap: '44px',
        alignItems: 'start',
        '& > *': { minWidth: 0 },
      }}
    >
      <Box>
        <Box sx={eyebrowSx}>Sample result</Box>
        <Box component="h2" id="result-heading" sx={h2Sx}>
          Plain answers, ranked by risk.
        </Box>
        <Box component="p" sx={{ ...subSx, mb: '24px' }}>
          A score, a short list, and a fix for each item. Press the button to replay the sample
          scan.
        </Box>
        <Box
          component="ul"
          sx={{ display: 'grid', gap: '10px', listStyle: 'none', mt: '22px', mb: '28px', p: 0 }}
        >
          {CHECKLIST.map((c) => (
            <Box
              component="li"
              key={c}
              sx={{
                display: 'flex',
                gap: '11px',
                fontSize: '15px',
                color: SH.muted,
                '&::before': {
                  content: '""',
                  width: 18,
                  height: 18,
                  mt: '3px',
                  flexShrink: 0,
                  borderRadius: '6px',
                  background: `${SH.mintDim} ${checkIconSvg} center/contain no-repeat`,
                },
              }}
            >
              {c}
            </Box>
          ))}
        </Box>
        <Box
          component="button"
          type="button"
          onClick={replay}
          // aria-disabled (not disabled) keeps keyboard focus on the button while it replays.
          aria-disabled={step !== null}
          sx={btnMintSx}
        >
          {step !== null ? 'Replaying…' : 'Replay sample scan'}
        </Box>
      </Box>

      <ReportFrame url={SAMPLE_RESULT.url} tag={<SampleTag>Sample data</SampleTag>}>
        {step !== null ? <Scanning step={step} /> : <SampleResult key={runs} animate={runs > 0} />}
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '12px',
            flexWrap: 'wrap',
            mt: '18px',
            pt: '16px',
            borderTop: `1px solid ${SH.line}`,
            fontSize: '12.5px',
            color: SH.faint,
          }}
        >
          <span>Quick scan · sample data · {SCAN_CHECKS.length} checks</span>
        </Box>
      </ReportFrame>
    </Section>
  );
};
