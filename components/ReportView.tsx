'use client';

import React, { useMemo } from 'react';
import { Box } from '@mui/material';
import dynamic from 'next/dynamic';
import NextLink from 'next/link';
import type {
  BadgeInfo,
  PqHybridStatus,
  ScanFinding,
  ScanReport,
  TlsCertificateSummary,
  TlsSummary,
} from '@/lib/ui/types';
import { gradeColor, gradeLabel, scoreToGrade } from '@/lib/ui/grade';
import { SH, type SiteTone, TONES } from '@/lib/ui/theme/tokens';
import { ReportActions } from '@/components/ReportActions';
import { CiSnippet } from '@/components/CiSnippet';
import { InfoTip } from '@/components/InfoTip';
import { stripUrlQuery } from '@/lib/scanner/stripUrl';
import { EXAMPLE_SCAN_URLS } from '@/lib/exampleTargets';
import { badgeBlockers } from '@/lib/badge/eligibility';
import {
  FindingCard,
  FindingList,
  ReportFrame,
  SampleTag,
  ScoreHeader,
  ScoreRing,
  SEVERITY_ORDER,
  SeverityCounts,
  TonePill,
} from '@/components/reportParts';

/** Loaded on demand: it carries the badge and AI-readiness code, which the rest of the report doesn't need. */
const AiReadinessCard = dynamic(() =>
  import('@/components/AiReadinessCard').then((m) => m.AiReadinessCard),
);

/** The host the badge token signs (lowercase hostname of the scanned URL), or undefined. */
function badgeHost(targetUrl: string | undefined): string | undefined {
  try {
    return targetUrl ? new URL(targetUrl).hostname.toLowerCase() : undefined;
  } catch {
    return undefined;
  }
}

const FindingRow: React.FC<{ finding: ScanFinding }> = ({ finding }) => (
  <FindingCard kind={finding.severity} title={finding.title} fix={finding.remediation}>
    <Box component="p" sx={{ m: 0 }}>
      {finding.description}
    </Box>
    <Box
      sx={{
        mt: '6px',
        fontFamily: SH.mono,
        fontSize: '12.5px',
        color: SH.faint,
        wordBreak: 'break-word',
      }}
    >
      {finding.category.replace(/_/g, ' ')}
      {finding.location ? ` · ${finding.location}` : ''}
    </Box>
    <Box
      component="pre"
      aria-label="Evidence"
      sx={{
        mt: '8px',
        mb: 0,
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
      {finding.evidence}
    </Box>
  </FindingCard>
);

const PQ_STATUS: Record<
  'yes' | 'no' | 'unknown',
  { label: string; tone: SiteTone; explanation: string }
> = {
  yes: {
    label: 'Yes',
    tone: 'mint',
    explanation:
      'Hybrid post-quantum key exchange negotiated: traffic recorded today stays protected against future quantum decryption.',
  },
  no: {
    label: 'No',
    tone: 'high',
    explanation:
      'Classical key exchange only. Recorded traffic could be decrypted later by a quantum computer ("harvest now, decrypt later"). Enable hybrid PQ TLS at your CDN or load balancer if offered.',
  },
  unknown: {
    label: 'Not tested',
    tone: 'muted',
    explanation:
      "We couldn't confirm hybrid post-quantum key exchange support for this host. This is not a failure.",
  },
};

function pqStatusKey(status: PqHybridStatus): keyof typeof PQ_STATUS {
  if (status === true) return 'yes';
  if (status === false) return 'no';
  return 'unknown';
}

const TlsRow: React.FC<{ label: string; tip: string; children: React.ReactNode }> = ({
  label,
  tip,
  children,
}) => (
  <Box
    sx={{
      display: 'grid',
      gridTemplateColumns: { xs: '1fr', sm: '190px 1fr' },
      gap: { xs: '2px', sm: '16px' },
      py: '10px',
      borderTop: `1px solid ${SH.line}`,
    }}
  >
    <Box sx={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
      <Box component="span" sx={{ fontSize: '13px', color: SH.muted }}>
        {label}
      </Box>
      <InfoTip title={tip} />
    </Box>
    <Box sx={{ fontSize: '14px', color: SH.text, minWidth: 0 }}>{children}</Box>
  </Box>
);

function formatCertKey(cert: TlsCertificateSummary): string {
  const bits = cert.keyBits == null ? '' : ` ${cert.keyBits}-bit`;
  return `${cert.keyType}${bits}${cert.curve ? ` (${cert.curve})` : ''}`;
}

function expiryDisplay(days: number): { text: string; color?: string } {
  if (days < 0) {
    return { text: `Expired ${Math.abs(days)} days ago`, color: SH.crit };
  }
  if (days === 0) return { text: 'Expires today', color: SH.crit };
  const text = `In ${days} ${days === 1 ? 'day' : 'days'}`;
  return days <= 14 ? { text, color: SH.high } : { text };
}

function autoRenewText(signal: boolean | string): string {
  if (signal === true) return 'Renewal looks automated (short-lived / ACME-style issuance).';
  if (signal === false) {
    return 'No automation signal. Automate renewal before maximum lifetimes shrink further.';
  }
  return signal;
}

const TlsCertRows: React.FC<{ cert: TlsCertificateSummary }> = ({ cert }) => {
  const expiry = expiryDisplay(cert.daysUntilExpiry);
  const overLifetime = cert.lifetimeDays > cert.maxLifetimeDays;

  return (
    <>
      <TlsRow label="Certificate key" tip="Public key algorithm and size of the leaf certificate.">
        {formatCertKey(cert)}
      </TlsRow>
      <TlsRow label="Issuer" tip="Certificate authority that issued the leaf certificate.">
        <Box component="span" sx={{ wordBreak: 'break-word' }}>
          {cert.issuer || '—'}
        </Box>
      </TlsRow>
      <TlsRow label="Expires" tip="Days until the leaf certificate's notAfter date.">
        <Box component="span" sx={{ color: expiry.color }}>
          {expiry.text}
        </Box>
      </TlsRow>
      <TlsRow
        label="Lifetime"
        tip="Certificate validity period vs. the maximum publicly trusted CAs may issue today. Limits keep shrinking, so renewal should be automated."
      >
        <Box component="span" sx={{ color: overLifetime ? SH.high : undefined }}>
          {cert.lifetimeDays} days (max allowed {cert.maxLifetimeDays})
          {overLifetime && ' · exceeds current limit'}
        </Box>
      </TlsRow>
      {cert.autoRenewSignal !== undefined && (
        <TlsRow label="Auto-renew" tip="Heuristic based on issuer and certificate lifetime.">
          {autoRenewText(cert.autoRenewSignal)}
        </TlsRow>
      )}
    </>
  );
};

export const TlsReadinessCard: React.FC<{ tls: TlsSummary }> = ({ tls }) => {
  const pq = PQ_STATUS[pqStatusKey(tls.pqHybrid)];

  return (
    <Box
      component="section"
      aria-labelledby="dl-tls-heading"
      sx={{
        mt: '20px',
        p: { xs: '18px', sm: '22px' },
        borderRadius: '16px',
        border: `1px solid ${SH.violetBorder}`,
        background: `radial-gradient(ellipse 60% 100% at 100% 0%, ${SH.violetDim}, transparent 60%), ${SH.bg2}`,
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
        <Box
          component="h3"
          id="dl-tls-heading"
          sx={{ m: 0, fontSize: '17px', fontWeight: 700, letterSpacing: '-0.02em', color: SH.text }}
        >
          TLS &amp; quantum readiness
        </Box>
        <InfoTip title="Observed during a single TLS handshake with the target host. Passive; no downgrade or cipher probing." />
      </Box>
      <Box sx={{ fontFamily: SH.mono, fontSize: '12px', color: SH.muted, mt: '2px' }}>
        {tls.host}:{tls.port}
      </Box>

      {tls.error && (
        <Box
          role="status"
          sx={{
            mt: '12px',
            p: '12px',
            fontSize: '13px',
            borderRadius: '8px',
            border: `1px solid ${SH.line2}`,
            color: SH.muted,
          }}
        >
          TLS check incomplete: {tls.error}
        </Box>
      )}

      <Box sx={{ mt: '12px' }}>
        <TlsRow
          label="TLS version"
          tip="Protocol version negotiated. TLS 1.3 is current best practice."
        >
          {tls.version || '—'}
        </TlsRow>
        <TlsRow
          label="Post-quantum hybrid"
          tip="Hybrid key exchange (e.g. X25519MLKEM768) pairs a classical and a post-quantum algorithm."
        >
          <TonePill tone={pq.tone}>{pq.label}</TonePill>
          <Box sx={{ fontSize: '13px', color: SH.muted, mt: '6px' }}>{pq.explanation}</Box>
        </TlsRow>
        <TlsRow label="Key exchange group" tip="Named group used for the TLS key exchange.">
          {tls.keyExchangeGroup || 'Not reported'}
        </TlsRow>

        {tls.cert ? (
          <TlsCertRows cert={tls.cert} />
        ) : (
          <TlsRow label="Certificate" tip="Leaf certificate presented by the server.">
            <Box component="span" sx={{ color: SH.muted }}>
              Certificate details not available.
            </Box>
          </TlsRow>
        )}

        {typeof tls.chromeP256Distrust === 'boolean' && (
          <TlsRow
            label="Chrome P-256 CA"
            tip="Chrome plans to stop trusting ECDSA P-256 CA keys starting March 15, 2027."
          >
            {tls.chromeP256Distrust ? (
              <>
                <TonePill tone={tls.leafOutlivesCutoff ? 'crit' : 'high'}>
                  {tls.leafOutlivesCutoff ? 'Action needed' : 'Renew off P-256'}
                </TonePill>
                <Box sx={{ fontSize: '13px', color: SH.muted, mt: '6px' }}>
                  {tls.leafOutlivesCutoff
                    ? 'Certificate chains to a P-256 CA and outlives the March 15, 2027 Chrome distrust cutoff.'
                    : 'Chains to a P-256 CA. Your current certificate expires before March 15, 2027; switch to a non-P-256 CA on renewal.'}
                </Box>
              </>
            ) : (
              <>
                <TonePill tone="mint">OK</TonePill>
                <Box sx={{ fontSize: '13px', color: SH.muted, mt: '6px' }}>
                  No ECDSA P-256 CA key in the verified chain.
                </Box>
              </>
            )}
          </TlsRow>
        )}
      </Box>
    </Box>
  );
};

export interface ReportViewProps {
  report: ScanReport;
  mock?: boolean;
  /** Age of a cached result, e.g. "3 minutes ago", or '' when its timestamp is unavailable. */
  cachedAgo?: string | null;
  /**
   * When the site reached its daily scan limit and this is its latest stored report: the time that
   * report was completed, already formatted. Replaces the cached note.
   */
  staleAt?: string | null;
  /** Badge token from the scan response; present only when both scores are at least 80. */
  badge?: BadgeInfo | null;
  /** Signed handle from the scan response; shows "Create share link" when present. */
  shareToken?: string | null;
  /** True on a public /r/<id> page: tagged as a shared report. */
  shared?: boolean;
}

const resultTagSx = {
  flexShrink: 0,
  fontSize: '10.5px',
  fontWeight: 700,
  letterSpacing: '0.1em',
  textTransform: 'uppercase',
  color: TONES.mint.fg,
  background: TONES.mint.bg,
  px: '8px',
  py: '3px',
  borderRadius: '6px',
} as const;

export const ReportView: React.FC<ReportViewProps> = ({
  report,
  mock,
  cachedAgo,
  staleAt,
  badge,
  shareToken,
  shared,
}) => {
  const grade = scoreToGrade(report.summary.score);
  const color = gradeColor(grade);
  const sorted = useMemo(() => {
    return [...report.findings].sort(
      (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
    );
  }, [report.findings]);

  const { meta, summary } = report;
  const redirectedUrl =
    meta.scannedUrl && meta.scannedUrl !== meta.targetUrl ? stripUrlQuery(meta.scannedUrl) : null;
  const isExample = (EXAMPLE_SCAN_URLS as readonly string[]).includes(meta.targetUrl);

  return (
    <ReportFrame
      url={meta.targetUrl}
      labelledBy="dl-report-heading"
      tag={
        mock ? (
          <SampleTag>Sample report</SampleTag>
        ) : (
          <Box component="span" sx={resultTagSx}>
            {shared
              ? 'Shared report'
              : staleAt != null
                ? 'Stale result'
                : cachedAgo != null
                  ? 'Cached result'
                  : 'Live result'}
          </Box>
        )
      }
    >
      <ScoreHeader ring={<ScoreRing score={summary.score} color={color} animate />}>
        <Box
          component="h2"
          id="dl-report-heading"
          sx={{ m: 0, fontSize: '22px', letterSpacing: '-0.03em', fontWeight: 750, color: SH.text }}
        >
          Grade {grade} · {gradeLabel(grade)}
        </Box>
        <Box component="p" sx={{ fontSize: '14px', color: SH.muted, mt: '4px', mb: '12px' }}>
          Exposure score {summary.score}/100 · {meta.mode} scan · {meta.pagesFetched} pages ·{' '}
          {(meta.durationMs / 1000).toFixed(1)}s
        </Box>
        {redirectedUrl && (
          <Box
            component="p"
            sx={{
              fontSize: '12.5px',
              fontFamily: SH.mono,
              color: SH.muted,
              mt: '-6px',
              mb: '12px',
              wordBreak: 'break-all',
            }}
          >
            Redirected to {redirectedUrl}
          </Box>
        )}
        <SeverityCounts counts={summary} />
        <Box
          sx={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            gap: '10px',
            mt: '14px',
          }}
        >
          <ReportActions
            report={report}
            sample={mock}
            shareToken={mock || shared ? null : shareToken}
          />
          <Box
            component={NextLink}
            href="/methodology"
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              minHeight: 44,
              px: '6px',
              fontSize: '14px',
              color: SH.mint,
            }}
          >
            How scoring works
          </Box>
        </Box>
      </ScoreHeader>

      {staleAt != null && (
        <Box
          role="note"
          data-testid="stale-note"
          sx={{
            mt: '18px',
            p: '12px 16px',
            borderRadius: '12px',
            background: TONES.high.bg,
            border: `1px solid ${TONES.high.fg}`,
            fontSize: '13.5px',
            color: SH.text,
          }}
        >
          {staleAt
            ? `Showing the latest result from ${staleAt}.`
            : 'Showing the latest stored result.'}{' '}
          This site has reached today&apos;s scan limit.
        </Box>
      )}

      {cachedAgo && staleAt == null && (
        <Box
          role="note"
          data-testid="cached-note"
          sx={{
            mt: '18px',
            p: '12px 16px',
            borderRadius: '12px',
            background: SH.mintDim,
            border: `1px solid ${SH.mintBorder}`,
            fontSize: '13.5px',
            color: SH.text,
          }}
        >
          <Box component="strong" sx={{ color: SH.mint, mr: '6px' }}>
            {isExample ? 'Example scan, refreshed daily.' : `Cached result from ${cachedAgo}.`}
          </Box>
          {isExample
            ? `Last refreshed ${cachedAgo}. It did not use one of your free scans.`
            : 'This is a recent scan of the same site, so it did not use one of your free scans.'}
        </Box>
      )}

      {meta.partial && (
        <Box
          role="note"
          sx={{
            mt: '18px',
            p: '14px 16px',
            borderRadius: '12px',
            background: SH.highDim,
            border: `1px solid ${SH.highBorder}`,
            fontSize: '13.5px',
            color: SH.text,
          }}
        >
          <Box component="strong" sx={{ color: SH.high, mr: '6px' }}>
            Partial scan:
          </Box>{' '}
          {meta.partial.message}
        </Box>
      )}

      {report.aiReadiness && (
        <AiReadinessCard
          ai={report.aiReadiness}
          securityScore={summary.score}
          badge={badge}
          host={badgeHost(meta.targetUrl)}
          blockers={badgeBlockers(report)}
          shared={shared}
          sharedOn={
            shared
              ? new Date(meta.completedAt).toLocaleDateString('en-US', {
                  dateStyle: 'long',
                  timeZone: 'UTC',
                })
              : null
          }
        />
      )}

      {report.tls && <TlsReadinessCard tls={report.tls} />}

      {!mock && !shared && !isExample && <CiSnippet targetUrl={meta.targetUrl} />}

      <Box sx={{ display: 'flex', alignItems: 'center', gap: '6px', mt: '24px' }}>
        <Box
          component="h3"
          sx={{ m: 0, fontSize: '17px', fontWeight: 700, letterSpacing: '-0.02em', color: SH.text }}
        >
          Findings ({sorted.length})
        </Box>
        <InfoTip title="Evidence is redacted; we never store plaintext secrets." />
      </Box>

      {sorted.length === 0 ? (
        <Box component="p" sx={{ color: SH.muted, mt: '12px', mb: 0 }}>
          No issues detected in this pass.
        </Box>
      ) : (
        <FindingList label="Findings">
          {sorted.map((f) => (
            <FindingRow key={f.id} finding={f} />
          ))}
        </FindingList>
      )}

      {report.disclaimers.length > 0 && (
        <Box
          sx={{
            mt: '18px',
            pt: '16px',
            borderTop: `1px solid ${SH.line}`,
            display: 'grid',
            gap: '4px',
          }}
        >
          {report.disclaimers.map((d) => (
            <Box component="p" key={d} sx={{ m: 0, fontSize: '12.5px', color: SH.faint }}>
              {d}
            </Box>
          ))}
        </Box>
      )}
    </ReportFrame>
  );
};
