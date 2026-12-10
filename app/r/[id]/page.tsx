import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { Box } from '@mui/material';
import { ReportView } from '@/components/ReportView';
import { SxLink } from '@/components/SxLink';
import { badgeBlockers } from '@/lib/badge/eligibility';
import { mintBadgeToken } from '@/lib/server/badge';
import { loadSharedReport } from '@/lib/server/sharedReport';
import { SITE_URL } from '@/lib/site';
import { BRAND } from '@/lib/ui/siteConfig';
import { reportHost } from '@/lib/ui/exportReport';
import { gradeColor, scoreToGrade } from '@/lib/ui/grade';
import type { BadgeInfo, ScanReport } from '@/lib/ui/types';
import { SH } from '@/lib/ui/theme/tokens';
import { btnGhostSx, btnMintSx, eyebrowSx, wrapSx } from '@/lib/ui/theme/styles';

/** Read from the database on every request: a link must stop working when it expires. */
export const dynamic = 'force-dynamic';

type Params = { params: Promise<{ id: string }> };

export async function generateMetadata({ params }: Params): Promise<Metadata> {
  const { id } = await params;
  const lookup = await loadSharedReport(id);
  const path = `/r/${id}`;
  if (lookup.state !== 'ok') {
    return { title: 'Shared report', robots: { index: false, follow: false } };
  }
  const { report } = lookup;
  const host = reportHost(report);
  const title = `${host} exposure report · ${BRAND.name}`;
  const ai = report.aiReadiness ? `, AI-ready ${report.aiReadiness.score}/100` : '';
  const description = `Passive scan of ${host}: security score ${report.summary.score}/100${ai}. Shared with a Deploylens link.`;
  const image = {
    url: `${path}/opengraph-image`,
    width: 1200,
    height: 630,
    alt: `${host}: Deploylens report`,
  };
  return {
    title: { absolute: title },
    description,
    // Never indexed: a shared report is for people who have the link.
    robots: { index: false, follow: false },
    alternates: { canonical: `${SITE_URL}${path}` },
    openGraph: {
      type: 'website',
      siteName: BRAND.name,
      title,
      description,
      url: `${SITE_URL}${path}`,
      images: [image],
    },
    twitter: { card: 'summary_large_image', title, description, images: [image.url] },
  };
}

/** The badge the report earned, minted now (a shared report stores no token). Never throws. */
function badgeFor(report: ScanReport): BadgeInfo | null {
  try {
    if (badgeBlockers(report).length > 0) return null;
    return (
      mintBadgeToken(
        new URL(report.meta.targetUrl).hostname,
        report.summary.score,
        report.aiReadiness!.score,
      ) ?? null
    );
  } catch {
    return null;
  }
}

const dateOf = (iso: string) =>
  new Date(iso).toLocaleDateString('en-US', { dateStyle: 'long', timeZone: 'UTC' });

const ScoreChip: React.FC<{ label: string; value: string; color: string }> = ({
  label,
  value,
  color,
}) => (
  <Box
    sx={{
      px: '14px',
      py: '8px',
      borderRadius: '12px',
      background: SH.surface,
      border: `1px solid ${SH.line2}`,
      fontSize: '13px',
      color: SH.muted,
    }}
  >
    {label}{' '}
    <Box component="strong" sx={{ color, fontSize: '16px' }}>
      {value}
    </Box>
  </Box>
);

export default async function SharedReportPage({ params }: Params) {
  const { id } = await params;
  const lookup = await loadSharedReport(id);

  if (lookup.state === 'missing') notFound();
  if (lookup.state === 'unavailable') {
    return (
      <Box component="section" sx={{ ...wrapSx, pt: { xs: '56px', sm: '96px' }, pb: '48px' }}>
        <Box component="h1" sx={{ m: 0, fontSize: '28px', color: SH.text }}>
          Shared report is temporarily unavailable
        </Box>
        <Box component="p" sx={{ color: SH.muted, fontSize: '17px', maxWidth: '56ch' }}>
          We could not load this report right now. Please try again in a moment.
        </Box>
      </Box>
    );
  }

  const { report, expiresAt } = lookup;
  const host = reportHost(report);
  const grade = scoreToGrade(report.summary.score);

  return (
    <Box
      component="section"
      aria-labelledby="dl-shared-heading"
      sx={{ pt: { xs: '44px', sm: '64px' }, pb: '48px' }}
    >
      <Box sx={{ ...wrapSx, maxWidth: 900 }}>
        <Box sx={eyebrowSx}>Shared Deploylens report</Box>
        <Box
          component="h1"
          id="dl-shared-heading"
          sx={{
            fontSize: 'clamp(28px, 5vw, 44px)',
            lineHeight: 1.1,
            letterSpacing: '-0.04em',
            fontWeight: 800,
            m: 0,
            mb: '12px',
            color: SH.text,
            wordBreak: 'break-word',
          }}
        >
          {host}
        </Box>
        <Box component="p" sx={{ fontSize: '14px', color: SH.muted, m: 0, mb: '16px' }}>
          Scanned {dateOf(report.meta.completedAt)} · this link expires {dateOf(expiresAt)}
        </Box>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '10px', mb: '20px' }}>
          <ScoreChip
            label="Security score"
            value={`${report.summary.score}/100 (${grade})`}
            color={gradeColor(grade)}
          />
          {report.aiReadiness && (
            <ScoreChip
              label="AI-ready score"
              value={`${report.aiReadiness.score}/100`}
              color={SH.mint}
            />
          )}
        </Box>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '12px', mb: '8px' }}>
          <SxLink href="/scan" sx={btnMintSx}>
            Scan your own site
          </SxLink>
          <SxLink href="/methodology" sx={btnGhostSx}>
            How scoring works
          </SxLink>
        </Box>

        <Box sx={{ mt: '24px' }}>
          <ReportView report={report} shared badge={badgeFor(report)} />
        </Box>

        <Box
          sx={{
            mt: '28px',
            p: { xs: '18px', sm: '24px' },
            borderRadius: '16px',
            background: SH.surface,
            border: `1px solid ${SH.line2}`,
          }}
        >
          <Box component="h2" sx={{ m: 0, fontSize: '19px', fontWeight: 700, color: SH.text }}>
            Check your own app
          </Box>
          <Box component="p" sx={{ color: SH.muted, fontSize: '15px', mt: '6px', mb: '16px' }}>
            Free, passive and no signup. Scan the app you shipped and copy the fix prompt into your
            AI coding tool.
          </Box>
          <SxLink href="/scan" sx={btnMintSx}>
            Scan your own site
          </SxLink>
        </Box>
      </Box>
    </Box>
  );
}
