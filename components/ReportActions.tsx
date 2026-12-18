'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Box } from '@mui/material';
import { CopyButton } from '@/components/CopyButton';
import { Icon } from '@/components/Icon';
import { formatUtcDate } from '@/lib/formatDate';
import { buildAiFixPrompt } from '@/lib/ui/fixPrompt';
import {
  downloadText,
  reportFilename,
  reportToJson,
  reportToMarkdown,
} from '@/lib/ui/exportReport';
import { shareOnXUrl } from '@/lib/shareOnX';
import { createShareLink } from '@/lib/ui/scanService';
import type { ScanReport } from '@/lib/ui/types';
import { SH } from '@/lib/ui/theme/tokens';

const visuallyHidden = {
  position: 'absolute',
  width: '1px',
  height: '1px',
  overflow: 'hidden',
  clipPath: 'inset(50%)',
  whiteSpace: 'nowrap',
} as const;

const actionSx = {
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: '7px',
  minInlineSize: 44,
  minBlockSize: 44,
  px: '14px',
  py: '8px',
  borderRadius: '11px',
  border: `1px solid ${SH.line2}`,
  background: SH.surface2,
  color: SH.text,
  fontFamily: SH.font,
  fontSize: '13px',
  fontWeight: 650,
  cursor: 'pointer',
  whiteSpace: 'nowrap',
  '&:hover': { borderColor: SH.faint, background: SH.surface3 },
  '&:focus-visible': { outline: `2px solid ${SH.mint}`, outlineOffset: '2px' },
  '&:disabled': { opacity: 0.6, cursor: 'progress' },
} as const;

const DownloadButtons: React.FC<{ report: ScanReport; sample?: boolean }> = ({
  report,
  sample,
}) => (
  <>
    <Box
      component="button"
      type="button"
      sx={actionSx}
      onClick={() =>
        downloadText(
          reportFilename(report, 'md'),
          'text/markdown',
          reportToMarkdown(report, { sample }),
        )
      }
    >
      <Icon name="download" size={15} />
      <span>Download Markdown</span>
    </Box>
    <Box
      component="button"
      type="button"
      sx={actionSx}
      onClick={() =>
        downloadText(reportFilename(report, 'json'), 'application/json', reportToJson(report))
      }
    >
      <Icon name="download" size={15} />
      <span>Download JSON</span>
    </Box>
  </>
);

type ShareState =
  | { phase: 'idle' }
  | { phase: 'creating' }
  | { phase: 'done'; url: string; expiresAt: string }
  | { phase: 'error'; message: string };

/** "Create share link": the only way a report becomes public. Nothing is stored before the click. */
const ShareControl: React.FC<{ shareToken: string; report: ScanReport }> = ({
  shareToken,
  report,
}) => {
  const [state, setState] = useState<ShareState>({ phase: 'idle' });
  const inputRef = useRef<HTMLInputElement>(null);

  // The link replaces the button: move focus to it so a keyboard or screen reader user lands there.
  const done = state.phase === 'done';
  useEffect(() => {
    if (done) inputRef.current?.focus();
  }, [done]);

  const create = async () => {
    setState({ phase: 'creating' });
    const result = await createShareLink(shareToken);
    setState(
      result.ok
        ? {
            phase: 'done',
            url: `${window.location.origin}${result.path}`,
            expiresAt: result.expiresAt,
          }
        : { phase: 'error', message: result.message },
    );
  };

  if (state.phase === 'done') {
    return (
      <Box
        data-testid="share-panel"
        role="status"
        aria-live="polite"
        sx={{
          flexBasis: '100%',
          display: 'grid',
          gap: '8px',
          p: '12px 14px',
          borderRadius: '12px',
          background: SH.mintDim,
          border: `1px solid ${SH.mintBorder}`,
        }}
      >
        <Box sx={{ fontSize: '13.5px', color: SH.text }}>
          <Box component="strong" sx={{ color: SH.mint }}>
            Share link created.
          </Box>{' '}
          Anyone with this link can read this report until it expires
          {state.expiresAt ? ` on ${formatUtcDate(state.expiresAt)}` : ' in 30 days'}. You cannot
          revoke it yourself; to have it taken down, ask through the contact link on the Acceptable
          Use page.
        </Box>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: '10px', alignItems: 'center' }}>
          <Box
            component="input"
            ref={inputRef}
            readOnly
            aria-label="Share link"
            value={state.url}
            onFocus={() => inputRef.current?.select()}
            sx={{
              flex: '1 1 220px',
              minWidth: 0,
              minBlockSize: 44,
              px: '12px',
              borderRadius: '11px',
              border: `1px solid ${SH.line2}`,
              background: SH.bg2,
              color: SH.text,
              fontFamily: SH.mono,
              fontSize: '13px',
            }}
          />
          <CopyButton text={state.url} label="Copy link" accent />
          <Box
            component="a"
            data-testid="share-on-x"
            href={shareOnXUrl({
              security: report.summary.score,
              ai: report.aiReadiness?.score,
              shareUrl: state.url,
            })}
            target="_blank"
            rel="noopener noreferrer"
            sx={{ ...actionSx, textDecoration: 'none' }}
          >
            <span>Share on X</span>
            <Box component="span" sx={visuallyHidden}>
              {' '}
              (opens in a new tab)
            </Box>
          </Box>
        </Box>
      </Box>
    );
  }

  return (
    <>
      <Box
        component="button"
        type="button"
        sx={actionSx}
        disabled={state.phase === 'creating'}
        onClick={() => void create()}
      >
        <Icon name="share" size={15} />
        <span>{state.phase === 'creating' ? 'Creating link…' : 'Create share link'}</span>
      </Box>
      {state.phase === 'error' && (
        <Box role="alert" sx={{ flexBasis: '100%', fontSize: '13px', color: SH.crit, mt: '-2px' }}>
          {state.message}
        </Box>
      )}
    </>
  );
};

export interface ReportActionsProps {
  report: ScanReport;
  /** From the scan response. Absent for sample and shared reports, which show no share button. */
  shareToken?: string | null;
  /**
   * The made-up sample report: no fix prompt (its findings are not real), and the Markdown export
   * is labelled as a sample. Its JSON carries the report's own "Demo data" disclaimer.
   */
  sample?: boolean;
}

/** Copy, export and share actions for a report. */
export const ReportActions: React.FC<ReportActionsProps> = ({ report, shareToken, sample }) => (
  <>
    {!sample && (
      <CopyButton text={() => buildAiFixPrompt(report)} label="Copy AI fix prompt" accent />
    )}
    <CopyButton text={() => reportToJson(report)} label="Copy JSON" />
    <DownloadButtons report={report} sample={sample} />
    {/* keyed: a different scan result starts again from the button */}
    {shareToken && <ShareControl key={shareToken} shareToken={shareToken} report={report} />}
  </>
);
