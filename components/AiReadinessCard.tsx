'use client';

import React from 'react';
import { Box } from '@mui/material';
import { Icon, type IconName } from '@/components/Icon';
import type {
  AiBotPolicy,
  AiCheckStatus,
  AiReadiness,
  AiReadinessCheck,
  BadgeInfo,
} from '@/lib/ui/types';
import { gradeColor, scoreToGrade } from '@/lib/ui/grade';
import { SH, TONES, type SiteTone } from '@/lib/ui/theme/tokens';
import { badgeMarkdown } from '@/lib/badge/markdown';
import { BADGE_HEIGHT, badgeLabel, badgeWidth } from '@/lib/badge/svg';
import { SITE_URL } from '@/lib/site';
import type { BadgeBlocker } from '@/lib/badge/eligibility';
import { CopyButton } from '@/components/CopyButton';
import { InfoTip } from '@/components/InfoTip';
import { ScoreRing, TonePill } from '@/components/reportParts';

const STATUS: Record<AiCheckStatus, { label: string; tone: SiteTone; icon: IconName }> = {
  pass: { label: 'Pass', tone: 'mint', icon: 'checkCircle' },
  warn: { label: 'Warn', tone: 'high', icon: 'error' },
  fail: { label: 'Fail', tone: 'crit', icon: 'cancel' },
  'n/a': { label: 'N/A', tone: 'muted', icon: 'remove' },
};

const BOT_TONE: Record<AiBotPolicy, SiteTone> = {
  allowed: 'mint',
  blocked: 'violet',
  unspecified: 'muted',
};

const pillSx = { fontSize: '12.5px', letterSpacing: '0.04em' } as const;

const CheckRow: React.FC<{ check: AiReadinessCheck }> = ({ check }) => {
  const st = STATUS[check.status] ?? STATUS['n/a'];
  const tone = TONES[st.tone];
  return (
    <Box
      component="li"
      data-testid={`ai-check-${check.id}`}
      data-status={check.status}
      sx={{
        display: 'grid',
        gridTemplateColumns: '24px 1fr',
        columnGap: '12px',
        px: '14px',
        py: '12px',
        borderRadius: '12px',
        background: SH.bg2,
        border: `1px solid ${SH.line}`,
      }}
    >
      <Icon name={st.icon} size={22} color={tone.fg} marginTop="1px" />
      <Box sx={{ minWidth: 0 }}>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '8px' }}>
          <Box component="h4" sx={{ m: 0, fontSize: '15px', color: SH.text }}>
            {check.label}
          </Box>
          <TonePill tone={st.tone} sx={pillSx}>
            {st.label}
          </TonePill>
        </Box>
        <Box component="p" sx={{ m: 0, mt: '4px', fontSize: '13.5px', color: SH.muted }}>
          {check.detail}
        </Box>
        {check.evidence && (
          <Box component="details" sx={{ mt: '2px' }}>
            <Box
              component="summary"
              sx={{
                display: 'flex',
                alignItems: 'center',
                minHeight: 44,
                cursor: 'pointer',
                fontSize: '13px',
                fontWeight: 600,
                color: SH.mint,
                '&:focus-visible': { outline: `2px solid ${SH.mint}`, outlineOffset: '2px' },
              }}
            >
              What we saw
            </Box>
            <Box
              component="pre"
              aria-label={`Evidence for ${check.label}`}
              sx={{
                m: 0,
                mb: '8px',
                p: '10px 12px',
                fontFamily: SH.mono,
                fontSize: '12.5px',
                lineHeight: 1.6,
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                borderRadius: '8px',
                background: SH.codeBg,
                border: `1px solid ${SH.line}`,
                color: SH.code,
              }}
            >
              {check.evidence}
            </Box>
          </Box>
        )}
      </Box>
    </Box>
  );
};

const BADGE_ALT = 'Shipbadge agent-ready badge';

/** The HTML a site owner pastes into a README or footer. */
export function badgeEmbedSnippet(
  token: string,
  scores: { ai: number; security: number; host?: string },
): string {
  const w = badgeWidth(scores);
  return `<a href="${SITE_URL}/badge/${token}"><img src="${SITE_URL}/badge/${token}.svg" alt="${BADGE_ALT}" width="${w}" height="${BADGE_HEIGHT}"></a>`;
}

/** The Markdown twin of the HTML snippet, for a README. */
export function badgeMarkdownSnippet(token: string): string {
  return badgeMarkdown({
    alt: BADGE_ALT,
    imageUrl: `${SITE_URL}/badge/${token}.svg`,
    linkUrl: `${SITE_URL}/badge/${token}`,
  });
}

const BadgeSection: React.FC<{
  badge: BadgeInfo | null | undefined;
  securityScore: number;
  aiScore: number;
  host?: string;
  blockers: BadgeBlocker[];
  /** On a shared page: a neutral note instead of "you earned" copy and the embed code. */
  sharedOn?: string | null;
  shared?: boolean;
}> = ({ badge, securityScore, aiScore, host, blockers, sharedOn, shared }) => {
  const eligible = blockers.length === 0;
  if (shared) {
    if (!badge || !eligible) return null;
    return (
      <Box data-testid="ai-badge-shared" sx={{ mt: '18px', fontSize: '13.5px', color: SH.muted }}>
        This site earned the agent-ready badge{sharedOn ? ` on ${sharedOn}` : ''}.
      </Box>
    );
  }
  const boxSx = {
    mt: '18px',
    p: '16px',
    borderRadius: '12px',
    border: `1px solid ${eligible ? SH.mintBorder : SH.line2}`,
    background: eligible ? SH.mintDim : SH.bg2,
  } as const;

  if (badge && eligible) {
    const scores = { ai: aiScore, security: securityScore, host };
    const snippet = badgeEmbedSnippet(badge.token, scores);
    return (
      <Box data-testid="ai-badge" sx={boxSx}>
        <Box component="h4" sx={{ m: 0, fontSize: '15px', color: SH.text }}>
          You earned the agent-ready badge
        </Box>
        <Box component="p" sx={{ m: '4px 0 12px', fontSize: '13.5px', color: SH.muted }}>
          Both scores are 80 or above and there are no critical or high findings. The badge is valid
          for 30 days; scan again to renew it.
        </Box>
        {/* eslint-disable-next-line @next/next/no-img-element -- a hosted SVG; next/image adds nothing */}
        <img
          src={`/badge/${badge.token}.svg`}
          alt={badgeLabel(scores)}
          width={badgeWidth(scores)}
          height={BADGE_HEIGHT}
          style={{ maxWidth: '100%', height: 'auto' }}
        />
        <Box
          component="pre"
          aria-label="Badge embed code"
          data-testid="ai-badge-snippet"
          sx={{
            m: '12px 0',
            p: '10px 12px',
            fontFamily: SH.mono,
            fontSize: '12.5px',
            lineHeight: 1.6,
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-all',
            borderRadius: '8px',
            background: SH.codeBg,
            border: `1px solid ${SH.line}`,
            color: SH.code,
          }}
        >
          {snippet}
        </Box>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '10px' }}>
          <CopyButton text={snippet} label="Copy badge embed" accent />
          <CopyButton text={() => badgeMarkdownSnippet(badge.token)} label="Copy Markdown" accent />
        </Box>
      </Box>
    );
  }

  if (blockers.includes('scores') || blockers.includes('severity')) {
    return (
      <Box data-testid="ai-badge-note" sx={boxSx}>
        <Box component="h4" sx={{ m: 0, fontSize: '15px', color: SH.text }}>
          Reach 80/80 to earn the badge
        </Box>
        <Box component="p" sx={{ m: '4px 0 0', fontSize: '13.5px', color: SH.muted }}>
          The agent-ready badge appears when the AI-ready score and the security score are both 80
          or above. Fix critical and high findings to earn it, whatever the scores. You are at
          AI-ready {aiScore} and security {securityScore}.
        </Box>
      </Box>
    );
  }
  if (blockers.includes('not_home')) {
    return (
      <Box data-testid="ai-badge-note" sx={boxSx}>
        <Box component="p" sx={{ m: 0, fontSize: '13.5px', color: SH.muted }}>
          Badges are issued for a site&apos;s home page over HTTPS. Scan{' '}
          <code>https://your-site/</code> without a port or path (and one that does not redirect to
          another host) to earn one.
        </Box>
      </Box>
    );
  }
  if (blockers.includes('skipped')) {
    return (
      <Box data-testid="ai-badge-note" sx={boxSx}>
        <Box component="p" sx={{ m: 0, fontSize: '13.5px', color: SH.muted }}>
          Some checks were skipped because the site answered slowly, so no badge was issued. Scan
          again to earn it.
        </Box>
      </Box>
    );
  }
  return null;
};

export const AiReadinessCard: React.FC<{
  ai: AiReadiness;
  securityScore: number;
  badge?: BadgeInfo | null;
  /** The scanned host, drawn on the badge (the same one the token signs). */
  host?: string;
  /** Why no badge (from badgeBlockers); omit for none. */
  blockers?: BadgeBlocker[];
  /** True on a shared report page; `sharedOn` is the scan date shown with the badge note. */
  shared?: boolean;
  sharedOn?: string | null;
}> = ({ ai, securityScore, badge, host, blockers = [], shared, sharedOn }) => {
  const color = gradeColor(scoreToGrade(ai.score));
  const bots = Object.entries(ai.bots);
  return (
    <Box
      component="section"
      aria-labelledby="dl-ai-heading"
      data-testid="ai-readiness-card"
      sx={{
        mt: '20px',
        p: { xs: '18px', sm: '22px' },
        borderRadius: '16px',
        border: `1px solid ${SH.mintBorder}`,
        background: `radial-gradient(ellipse 60% 100% at 100% 0%, ${SH.mintDim}, transparent 60%), ${SH.bg2}`,
      }}
    >
      <Box
        sx={{
          display: 'flex',
          flexDirection: { xs: 'column', sm: 'row' },
          gap: '20px',
          alignItems: { xs: 'flex-start', sm: 'center' },
        }}
      >
        <Box
          role="img"
          aria-label={`AI-ready score ${ai.score} out of 100`}
          data-testid="ai-score"
          sx={{ flexShrink: 0 }}
        >
          <ScoreRing score={ai.score} color={color} />
        </Box>
        <Box sx={{ minWidth: 0 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <Box
              component="h3"
              id="dl-ai-heading"
              sx={{
                m: 0,
                fontSize: '17px',
                fontWeight: 700,
                letterSpacing: '-0.02em',
                color: SH.text,
              }}
            >
              Agent exposure · AI-ready {ai.score}/100
            </Box>
            <InfoTip title="What AI agents can see on your site, and what they should not. A separate score: it never changes the security score." />
          </Box>
          <Box component="p" sx={{ m: '4px 0 0', fontSize: '13.5px', color: SH.muted }}>
            Seven passive checks of what AI crawlers and agents find on your site. It is not an
            AI-SEO audit, and it is scored separately from security.
          </Box>
        </Box>
      </Box>

      <Box
        component="ul"
        aria-label="AI crawler policy per bot"
        data-testid="ai-bots"
        sx={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: '8px',
          m: '18px 0 0',
          p: 0,
          listStyle: 'none',
        }}
      >
        {bots.map(([name, policy]) => (
          <Box
            component="li"
            key={name}
            data-bot={name}
            data-policy={policy}
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              px: '10px',
              py: '5px',
              borderRadius: '8px',
              fontSize: '12.5px',
              fontWeight: 600,
              color: TONES[BOT_TONE[policy] ?? 'muted'].fg,
              background: TONES[BOT_TONE[policy] ?? 'muted'].bg,
            }}
          >
            <span>{name === '*' ? 'All other bots' : name}</span>
            <Box component="span" sx={{ fontWeight: 400, opacity: 0.9 }}>
              {policy}
            </Box>
          </Box>
        ))}
      </Box>
      <Box component="p" sx={{ m: '8px 0 0', fontSize: '12.5px', color: SH.faint }}>
        Blocking AI bots is a valid choice and is never a failure; the check only asks that you
        decide.
      </Box>

      <Box
        component="ul"
        aria-label="AI-readiness checks"
        sx={{ display: 'grid', gap: '10px', m: '16px 0 0', p: 0, listStyle: 'none' }}
      >
        {ai.checks.map((c) => (
          <CheckRow key={c.id} check={c} />
        ))}
      </Box>

      <BadgeSection
        badge={badge}
        securityScore={securityScore}
        aiScore={ai.score}
        host={host}
        blockers={blockers}
        shared={shared}
        sharedOn={sharedOn}
      />
    </Box>
  );
};
