'use client';

import React, { Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Box } from '@mui/material';
import dynamic from 'next/dynamic';
import { useSearchParams } from 'next/navigation';
import { CheckRow, ExampleTargetsRow, ScanBar } from '@/components/ScanBar';
import { EXAMPLE_TARGETS } from '@/lib/ui/siteConfig';
import { AgentsSection } from '@/components/landing/Agents';
import { SCAN_CHECKS } from '@/lib/ui/content';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import { formatRetryAfter } from '@/lib/ui/formatRetryAfter';
import {
  formatCachedAgo,
  formatCompletedAt,
  normalizeScanUrl,
  runFreeQuickScan,
  takeScanHandoff,
} from '@/lib/ui/scanService';
import { SCAN_FORM_NOTE } from '@/lib/ui/siteConfig';
import { useFreeScansLabel } from '@/lib/ui/useFreeScansLabel';
import type { BadgeInfo, ScanReport, ScanUiError } from '@/lib/ui/types';
import { SH, TONES } from '@/lib/ui/theme/tokens';
import { btnGhostSx, btnSmSx, eyebrowSx, wrapSx } from '@/lib/ui/theme/styles';

type ScanPhase = 'idle' | 'scanning' | 'done' | 'error';

function errorAlertSeverity(kind: ScanUiError['kind']): 'error' | 'warning' | 'info' {
  if (
    kind === 'rate_limit' ||
    kind === 'rate_limit_burst' ||
    kind === 'target_limit' ||
    kind === 'timeout'
  )
    return 'warning';
  if (kind === 'backend_unavailable' || kind === 'busy') return 'info';
  return 'error';
}

/** Errors that mean "not now": they get a calm explanation, a retry time and the cached examples. */
const BUSY_KINDS: ReadonlySet<ScanUiError['kind']> = new Set([
  'rate_limit',
  'rate_limit_burst',
  'target_limit',
  'busy',
]);

const BUSY_WHY: Partial<Record<ScanUiError['kind'], string>> = {
  rate_limit: 'Each network gets a few free scans a day, and yours have all been used.',
  rate_limit_burst: 'Several requests came from your network within a few seconds.',
  target_limit:
    'Many scans of this site were run today, so it has reached its daily limit. This is not a finding about the site.',
  busy: 'Many scans are running at once, so the scanner is at capacity. This is not a finding about your site.',
};

/** For a busy answer that says the whole service used its daily live-scan capacity. */
const BUSY_DAILY_WHY =
  "Shipbadge runs a limited number of live scans a day for everyone, and today's have all been used. It starts again at midnight UTC. This is not a finding about your site.";

/**
 * Only these two can still be answered from the cache (the others are refused before the cache is
 * looked at), so only they offer the example sites.
 */
const EXAMPLES_KINDS: ReadonlySet<ScanUiError['kind']> = new Set(['target_limit', 'busy']);

/** When to come back, as a sentence computed from Retry-After. */
function retrySentence(error: ScanUiError): string {
  const wait = error.retryAfterSeconds;
  if (wait == null || wait <= 0) return 'Please try again in a little while.';
  if (error.kind === 'rate_limit') return `Your limit resets in ${formatRetryAfter(wait)}.`;
  if (error.kind === 'busy' && error.busyReason === 'daily_capacity')
    return `Live scans start again in ${formatRetryAfter(wait)} (midnight UTC).`;
  if (error.kind === 'target_limit')
    return `This site's limit resets in ${formatRetryAfter(wait)} (midnight UTC).`;
  return `Retry in ${formatRetryAfter(wait)}.`;
}

/** The explanation under a busy or limit message: why, the example sites, and the cache note. */
const BusyHelp: React.FC<{ error: ScanUiError; onExample: (url: string) => void }> = ({
  error,
  onExample,
}) => (
  <Box data-testid="busy-help" sx={{ mt: '10px', fontSize: '14px', lineHeight: 1.55 }}>
    <Box component="p" sx={{ m: 0 }}>
      {error.kind === 'busy' && error.busyReason === 'daily_capacity'
        ? BUSY_DAILY_WHY
        : BUSY_WHY[error.kind]}
    </Box>
    {EXAMPLES_KINDS.has(error.kind) && (
      <>
        <Box component="p" sx={{ m: 0, mt: '8px' }}>
          You can try an example site. They are usually served from the cache, so they open without
          using a scan:
        </Box>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '8px', mt: '8px' }}>
          {EXAMPLE_TARGETS.map((ex) => (
            <Box
              component="button"
              type="button"
              key={ex.url}
              onClick={() => onExample(ex.url)}
              sx={{ ...btnGhostSx, ...btnSmSx, minHeight: 44, fontSize: '13px', maxWidth: '100%' }}
            >
              {ex.label}
            </Box>
          ))}
        </Box>
      </>
    )}
    <Box component="p" sx={{ m: 0, mt: '8px', color: SH.muted, fontSize: '13px' }}>
      Home-page results are normally cached for 10 minutes. A cached result does not use another
      scan.
    </Box>
  </Box>
);

const ALERT_TONE = { error: TONES.crit, warning: TONES.high, info: TONES.low } as const;

/** The report is only needed after a scan finishes, so it stays out of the first load. */
const loadReportView = () => import('@/components/ReportView');
const ReportView = dynamic(() => loadReportView().then((m) => m.ReportView));

/**
 * Start fetching the report view and the AI-ready card together, so the first result does not wait
 * for one chunk and then the other. Safe to call repeatedly: the bundler caches both imports.
 */
function preloadReportChunks(): void {
  void loadReportView();
  void import('@/components/AiReadinessCard');
}

const ScanProgress: React.FC<{ url: string }> = ({ url }) => {
  const host = (() => {
    try {
      return new URL(normalizeScanUrl(url) ?? '').host;
    } catch {
      return url;
    }
  })();
  return (
    <Box
      role="status"
      aria-live="polite"
      sx={{
        mt: '28px',
        p: { xs: '18px', sm: '26px' },
        borderRadius: '22px',
        background: SH.surface,
        border: `1px solid ${SH.line2}`,
      }}
    >
      <Box component="h2" sx={{ m: 0, fontSize: '17px', fontWeight: 700, color: SH.text }}>
        Scanning {host}…
      </Box>
      <Box component="p" sx={{ mt: '4px', mb: '16px', fontSize: '14px', color: SH.muted }}>
        Fetching pages and running passive rules…
      </Box>
      <Box
        sx={{
          position: 'relative',
          height: 6,
          borderRadius: '99px',
          background: SH.bg2,
          overflow: 'hidden',
          mb: '20px',
        }}
      >
        <Box
          sx={{
            position: 'absolute',
            inset: 0,
            width: '40%',
            borderRadius: '99px',
            background: SH.gradientText,
            animation: 'scanIndeterminate 1.4s ease-in-out infinite',
            '@keyframes scanIndeterminate': {
              from: { transform: 'translateX(-100%)' },
              to: { transform: 'translateX(250%)' },
            },
            '@media (prefers-reduced-motion: reduce)': {
              animation: 'none',
              width: '100%',
              opacity: 0.4,
            },
          }}
        />
      </Box>
      <Box
        component="ul"
        aria-label="Checks in this scan"
        sx={{
          display: 'grid',
          gap: '9px',
          fontFamily: SH.mono,
          fontSize: '13px',
          color: SH.muted,
          m: 0,
          p: 0,
          listStyle: 'none',
        }}
      >
        {SCAN_CHECKS.map((c) => (
          <Box
            component="li"
            key={c}
            sx={{
              display: 'flex',
              gap: '10px',
              '&::before': { content: '"○"', width: 14, color: SH.faint },
            }}
          >
            {c}
          </Box>
        ))}
      </Box>
    </Box>
  );
};

interface PageParams {
  demo: boolean;
  url: string | null;
}

/**
 * Reads the query string. It lives in its own component inside a Suspense boundary so the rest of
 * the page can be prerendered; it renders nothing and reports the values from an effect.
 */
const SearchParamsReader: React.FC<{ onRead: (params: PageParams) => void }> = ({ onRead }) => {
  const searchParams = useSearchParams();
  const demo = searchParams.get('demo') === '1';
  const url = searchParams.get('url');
  useEffect(() => {
    onRead({ demo, url });
  }, [demo, url, onRead]);
  return null;
};

export const ScanClient: React.FC = () => {
  const freeScans = useFreeScansLabel();
  const [urlInput, setUrlInput] = useState('');
  const [phase, setPhase] = useState<ScanPhase>('idle');
  const [report, setReport] = useState<ScanReport | null>(null);
  const [mock, setMock] = useState(false);
  const [cachedAgo, setCachedAgo] = useState<string | null>(null);
  const [staleAt, setStaleAt] = useState<string | null>(null);
  const [badge, setBadge] = useState<BadgeInfo | null>(null);
  const [shareToken, setShareToken] = useState<string | null>(null);
  const [uiError, setUiError] = useState<ScanUiError | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  // Set when a scan or sample load produces a result, so the initial ?demo=1 render is left alone.
  const revealResult = useRef(false);

  const loadDemo = useCallback(() => {
    const normalized = normalizeScanUrl(urlInput) || 'https://example.com';
    setReport(buildMockScanReport(normalized));
    setMock(true);
    setCachedAgo(null);
    setStaleAt(null);
    setBadge(null);
    setShareToken(null);
    setUiError(null);
    revealResult.current = true;
    preloadReportChunks();
    setPhase('done');
  }, [urlInput]);

  const scan = useCallback(async (target: string) => {
    setUrlInput(target);
    setUiError(null);
    setReport(null);
    setCachedAgo(null);
    setStaleAt(null);
    setBadge(null);
    setShareToken(null);
    setPhase('scanning');
    preloadReportChunks();
    const result = await runFreeQuickScan(target);
    if (result.ok) {
      setReport(result.report);
      setMock(false);
      setBadge(result.badge ?? null);
      setShareToken(result.shareToken ?? null);
      // Keep the result label even if its timestamp is unusable (''), not a live scan (null).
      setCachedAgo(result.cached ? (formatCachedAgo(result.cachedAt, Date.now()) ?? '') : null);
      setStaleAt(result.stale ? (formatCompletedAt(result.cachedAt) ?? '') : null);
      revealResult.current = true;
      setPhase('done');
      return;
    }
    setUiError(result.error);
    setPhase('error');
  }, []);

  // `?demo=1` shows the made-up sample report (it never runs a scan). `?url=` only pre-fills the
  // box: a scan from an outside link always needs a click, because a shared link must not spend
  // the visitor's free-scan quota.
  const onParams = useCallback((params: PageParams) => {
    if (params.url) setUrlInput((current) => current || params.url || '');
    if (params.demo) {
      setReport(buildMockScanReport('https://example.com'));
      setMock(true);
      setPhase('done');
    }
  }, []);

  // A URL handed over by the landing page scan box (one-shot sessionStorage entry) starts the scan
  // once. It is removed as soon as it is read, so a reload or Back does not scan again.
  useEffect(() => {
    const handedOver = takeScanHandoff();
    if (!handedOver) return;
    // Started from a microtask: the scan sets state, and an effect should not do that synchronously.
    void Promise.resolve().then(() => scan(handedOver));
  }, [scan]);

  // After a new result renders, bring it into view and move focus to its heading. The report view
  // loads on demand, so its heading may not exist yet when this runs: wait for it to appear.
  useEffect(() => {
    if (phase !== 'done' || !report || !revealResult.current) return;
    const node = resultRef.current;
    if (!node) return;
    const reveal = (): boolean => {
      const heading = node.querySelector<HTMLElement>('#dl-report-heading');
      if (!heading) return false;
      revealResult.current = false;
      const reduceMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
      node.scrollIntoView?.({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'start' });
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
      return true;
    };
    if (reveal()) return;
    const observer = new MutationObserver(() => {
      if (reveal()) observer.disconnect();
    });
    observer.observe(node, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [phase, report]);

  const severity = uiError ? errorAlertSeverity(uiError.kind) : 'info';
  const tone = ALERT_TONE[severity];

  return (
    <>
      <Suspense fallback={null}>
        <SearchParamsReader onRead={onParams} />
      </Suspense>
      <Box
        component="section"
        aria-labelledby="dl-scan-heading"
        sx={{ pt: { xs: '44px', sm: '64px' } }}
      >
        <Box sx={{ ...wrapSx, maxWidth: 900 }}>
          <Box sx={{ textAlign: 'center' }}>
            <Box sx={eyebrowSx}>Shipbadge scanner</Box>
            <Box
              component="h1"
              id="dl-scan-heading"
              sx={{
                fontSize: 'clamp(32px, 5vw, 52px)',
                lineHeight: 1.05,
                letterSpacing: '-0.045em',
                fontWeight: 800,
                m: 0,
                mb: '16px',
                color: SH.text,
              }}
            >
              Scan your AI-built app for leaks
            </Box>
            <Box
              component="p"
              sx={{
                fontSize: { xs: '16px', sm: '17px' },
                color: SH.muted,
                maxWidth: '58ch',
                mx: 'auto',
                mt: 0,
                mb: '30px',
              }}
            >
              Passive exposure checks for apps shipped from Lovable, Bolt, Cursor and Claude Code:
              secrets in bundles, .env probes, security headers, verbose /health pages and TLS
              quantum readiness. Not a pentest; no exploits.
            </Box>
          </Box>

          <ScanBar
            value={urlInput}
            onChange={setUrlInput}
            onSubmit={() => void scan(urlInput)}
            buttonLabel="Run free quick scan"
            busy={phase === 'scanning'}
            placeholder="https://your-app.vercel.app"
          />
          <CheckRow items={[freeScans, 'No signup', 'Read-only, passive checks']} />
          <ExampleTargetsRow
            disabled={phase === 'scanning'}
            onSelect={(exampleUrl) => {
              setUrlInput(exampleUrl);
              void scan(exampleUrl);
            }}
          />
          <Box
            component="p"
            sx={{
              textAlign: 'center',
              fontSize: '12px',
              color: SH.faint,
              mt: '14px',
              mb: 0,
              wordBreak: 'break-all',
            }}
          >
            {SCAN_FORM_NOTE}
            {mock && ' · sample report'}
          </Box>

          {phase === 'scanning' && <ScanProgress url={urlInput} />}

          {phase === 'error' && uiError && (
            <Alert
              severity={severity}
              variant="outlined"
              sx={{
                mt: '28px',
                borderRadius: '14px',
                color: SH.text,
                background: tone.bg,
                borderColor: tone.fg,
                fontFamily: SH.font,
                '& .MuiAlert-icon': { color: tone.fg },
              }}
              action={
                uiError.kind === 'backend_unavailable' ? (
                  <Box
                    component="button"
                    type="button"
                    onClick={loadDemo}
                    sx={{ ...btnGhostSx, ...btnSmSx }}
                  >
                    View sample
                  </Box>
                ) : uiError.kind === 'timeout' || uiError.kind === 'rate_limit_burst' ? (
                  <Box
                    component="button"
                    type="button"
                    onClick={() => void scan(urlInput)}
                    sx={{ ...btnGhostSx, ...btnSmSx }}
                  >
                    Try again
                  </Box>
                ) : undefined
              }
            >
              {uiError.message}{' '}
              {BUSY_KINDS.has(uiError.kind)
                ? retrySentence(uiError)
                : uiError.retryAfterSeconds != null &&
                  uiError.retryAfterSeconds > 0 &&
                  `Retry in ${formatRetryAfter(uiError.retryAfterSeconds)}.`}
              {BUSY_KINDS.has(uiError.kind) && (
                <BusyHelp
                  error={uiError}
                  onExample={(exampleUrl) => {
                    setUrlInput(exampleUrl);
                    void scan(exampleUrl);
                  }}
                />
              )}
            </Alert>
          )}

          {phase === 'done' && report && (
            <Box ref={resultRef} sx={{ mt: '32px' }}>
              <ReportView
                report={report}
                mock={mock}
                cachedAgo={cachedAgo}
                staleAt={staleAt}
                badge={badge}
                shareToken={shareToken}
              />
            </Box>
          )}
        </Box>
      </Box>

      <AgentsSection />
    </>
  );
};

export default ScanClient;
