// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ReportView, TlsReadinessCard } from '@/components/ReportView';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import type { ScanReport, TlsCertificateSummary, TlsSummary } from '@/lib/ui/types';

const cert = (overrides: Partial<TlsCertificateSummary> = {}): TlsCertificateSummary => ({
  subject: 'CN=example.com',
  issuer: "C=US, O=Let's Encrypt, CN=E6",
  keyType: 'EC',
  keyBits: 256,
  curve: 'prime256v1',
  signatureAlgorithm: 'ecdsa-with-SHA384',
  notBefore: '2026-10-01T00:00:00.000Z',
  notAfter: '2026-12-30T00:00:00.000Z',
  daysUntilExpiry: 63,
  lifetimeDays: 90,
  maxLifetimeDays: 200,
  ...overrides,
});

const tls = (overrides: Partial<TlsSummary> = {}): TlsSummary => ({
  host: 'example.com',
  port: 443,
  version: 'TLSv1.3',
  pqHybrid: 'unknown',
  keyExchangeGroup: 'X25519',
  cert: cert(),
  ...overrides,
});

const baseReport = (overrides: Partial<ScanReport> = {}): ScanReport => ({
  meta: {
    scanId: 's1',
    targetUrl: 'https://example.com/',
    mode: 'quick',
    startedAt: '2026-12-04T00:00:00.000Z',
    completedAt: '2026-12-04T00:00:03.000Z',
    pagesFetched: 3,
    durationMs: 3000,
  },
  summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, score: 95 },
  findings: [],
  disclaimers: [],
  ...overrides,
});

const pqRow = () => {
  const label = screen.getByText('Post-quantum hybrid');
  // label → label wrapper → row
  return label.parentElement!.parentElement as HTMLElement;
};

describe('ReportView CI snippet', () => {
  it('shows the Gate this in CI card with the scanned site on a real result', () => {
    const report = baseReport();
    report.meta.targetUrl = 'https://my-app.dev/';
    render(<ReportView report={report} />);
    const card = screen.getByTestId('ci-snippet');
    expect(card).toHaveTextContent('Gate this in CI');
    expect(card).toHaveTextContent(/only scan sites you own/i);
    expect(screen.getByTestId('ci-snippet-code').textContent).toContain(
      "url: 'https://my-app.dev/'",
    );
    expect(screen.getByTestId('ci-snippet-code').textContent).toContain(
      'uses: shipbadge/shipbadge@v1',
    );
    expect(within(card).getByRole('button', { name: 'Copy CI step' })).toBeInTheDocument();
  });

  it('is hidden on shared reports and on the example sites', () => {
    const { rerender } = render(<ReportView report={baseReport()} shared />);
    expect(screen.queryByTestId('ci-snippet')).toBeNull();
    const example = baseReport();
    example.meta.targetUrl = 'https://shipbadge.com/';
    rerender(<ReportView report={example} />);
    expect(screen.queryByTestId('ci-snippet')).toBeNull();
    const real = baseReport();
    real.meta.targetUrl = 'https://my-app.dev/';
    rerender(<ReportView report={real} />);
    expect(screen.queryByTestId('ci-snippet')).not.toBeNull();
  });

  it('is hidden on the sample report, like the AI fix prompt', () => {
    render(<ReportView report={buildMockScanReport('https://example.com/')} mock />);
    expect(screen.queryByTestId('ci-snippet')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Copy AI fix prompt' })).toBeNull();
  });
});

describe('ReportView', () => {
  it('renders the mock report: grade, counts, sample tag, sorted findings and disclaimers', () => {
    const report = buildMockScanReport('https://example.com/');
    render(<ReportView report={report} mock />);

    expect(screen.getByText('Sample report')).toBeInTheDocument();
    expect(screen.queryByText('Live result')).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Grade F · At risk' })).toBeInTheDocument();
    expect(screen.getByRole('img', { name: 'Score 33 out of 100' })).toBeInTheDocument();
    expect(
      screen.getByText('Exposure score 33/100 · quick scan · 4 pages · 4.2s'),
    ).toBeInTheDocument();
    expect(screen.getByText('1 Critical')).toBeInTheDocument();
    expect(screen.getByText('2 Info')).toBeInTheDocument();
    expect(screen.getByText(`Findings (${report.findings.length})`)).toBeInTheDocument();
    expect(screen.getByRole('article', { name: 'Grade F · At risk' })).toBeInTheDocument();

    // Critical sorts first; TLS info finding stays in the normal findings list.
    const findingTitles = screen
      .getAllByText(/Likely API key|Post-quantum key exchange support not tested/)
      .map((el) => el.textContent);
    expect(findingTitles[0]).toBe('Likely API key in client bundle');
    expect(screen.getByText('Post-quantum key exchange support not tested')).toBeInTheDocument();
    expect(screen.getByText(/^tls · example\.com:443$/)).toBeInTheDocument();

    expect(screen.getByText(/Passive scan only/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /TLS & quantum readiness/ })).toBeInTheDocument();
  });

  it('shows severity, evidence and fix for every finding', () => {
    const report = buildMockScanReport('https://example.com/');
    render(<ReportView report={report} />);

    const items = within(screen.getByRole('list', { name: 'Findings' })).getAllByRole('listitem');
    expect(items).toHaveLength(report.findings.length);

    const low = screen.getByText('Permissive CORS on API route').closest('li') as HTMLElement;
    expect(within(low).getByText('Low')).toHaveAttribute('data-tone', 'low');
    expect(within(low).getByLabelText('Evidence')).toHaveTextContent(
      'access-control-allow-origin: *',
    );
    expect(low).toHaveTextContent(/Fix: Restrict CORS to known front-end origins/);

    const critical = screen.getByText('Likely API key in client bundle').closest('li')!;
    expect(within(critical).getByText('Critical')).toHaveAttribute('data-tone', 'crit');
  });

  it('handles a clean live report without tls, findings, disclaimers or sample tag', () => {
    render(<ReportView report={baseReport()} />);

    expect(screen.getByRole('heading', { name: 'Grade A · Looking good' })).toBeInTheDocument();
    expect(screen.getByText('Live result')).toBeInTheDocument();
    expect(screen.getByText('No issues detected in this pass.')).toBeInTheDocument();
    expect(screen.queryByText('Sample report')).not.toBeInTheDocument();
    expect(screen.queryByText(/TLS & quantum readiness/)).not.toBeInTheDocument();
    expect(screen.queryByText(/^\d+ (Critical|High|Medium|Low|Info)$/)).not.toBeInTheDocument();
  });

  it('renders a finding without a location', () => {
    render(
      <ReportView
        report={baseReport({
          findings: [
            {
              id: 'x',
              severity: 'medium',
              category: 'info_disclosure',
              title: 'Server banner',
              description: 'd',
              evidence: 'server: nginx/1.18',
              remediation: 'Hide the version.',
            },
          ],
        })}
      />,
    );
    expect(screen.getByText('info disclosure')).toBeInTheDocument();
  });

  it('shows an unknown severity from the API as a muted pill instead of crashing', () => {
    render(
      <ReportView
        report={baseReport({
          findings: [
            {
              id: 'y',
              severity: 'severe' as ScanReport['findings'][number]['severity'],
              category: 'misconfig',
              title: 'Odd finding',
              description: 'd',
              evidence: 'e',
              remediation: 'r',
            },
          ],
        })}
      />,
    );
    expect(screen.getByText('severe')).toHaveAttribute('data-tone', 'muted');
  });

  it('shows redirected scannedUrl and partial-scan banner when provided by the API', () => {
    render(
      <ReportView
        report={baseReport({
          meta: {
            scanId: 's2',
            targetUrl: 'http://github.com/',
            scannedUrl: 'https://github.com/',
            mode: 'quick',
            startedAt: '2026-12-06T00:00:00.000Z',
            completedAt: '2026-12-06T00:00:01.000Z',
            pagesFetched: 0,
            durationMs: 900,
            partial: {
              reason: 'cert_expired',
              message: 'Only TLS checks ran because the certificate expired.',
            },
          },
        })}
      />,
    );

    expect(screen.getByText('Redirected to https://github.com/')).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent(
      'Partial scan: Only TLS checks ran because the certificate expired.',
    );
  });

  it('copies the AI fix prompt and raw JSON without disabling the buttons', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const report = buildMockScanReport('https://example.com/');
    render(<ReportView report={report} />);

    const fixBtn = screen.getByRole('button', { name: 'Copy AI fix prompt' });
    fireEvent.click(fixBtn);
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(writeText.mock.calls[0][0]).toContain('Fix everything Shipbadge found');
    expect(fixBtn).not.toBeDisabled();
    expect(fixBtn).toHaveAttribute('data-copied', '');

    const jsonBtn = screen.getByRole('button', { name: 'Copy JSON' });
    fireEvent.click(jsonBtn);
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(2));
    expect(JSON.parse(writeText.mock.calls[1][0]).meta.targetUrl).toBe('https://example.com/');
  });

  it('announces clipboard failures cleanly without throwing', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockRejectedValue(new Error('denied')) },
    });

    render(<ReportView report={baseReport()} />);
    const btn = screen.getByRole('button', { name: 'Copy AI fix prompt' });
    fireEvent.click(btn);
    await waitFor(() => expect(btn).toHaveAttribute('data-failed', ''));
    expect(btn).not.toBeDisabled();
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('TlsReadinessCard', () => {
  it('shows "Not tested" neutrally for pqHybrid unknown', () => {
    render(<TlsReadinessCard tls={tls({ pqHybrid: 'unknown' })} />);

    const row = pqRow();
    expect(within(row).getByText('Not tested')).toBeInTheDocument();
    expect(within(row).getByText(/This is not a failure/)).toBeInTheDocument();
    expect(within(row).queryByText('No')).not.toBeInTheDocument();
    expect(within(row).getByText('Not tested')).toHaveAttribute('data-tone', 'muted');
  });

  it('shows "Yes" for pqHybrid true', () => {
    render(<TlsReadinessCard tls={tls({ pqHybrid: true, keyExchangeGroup: 'X25519MLKEM768' })} />);
    const row = pqRow();
    expect(within(row).getByText('Yes')).toHaveAttribute('data-tone', 'mint');
    expect(
      within(row).getByText(/Hybrid post-quantum key exchange negotiated/),
    ).toBeInTheDocument();
    expect(screen.getByText('X25519MLKEM768')).toBeInTheDocument();
  });

  it('shows "No" for pqHybrid false', () => {
    render(<TlsReadinessCard tls={tls({ pqHybrid: false })} />);
    const row = pqRow();
    expect(within(row).getByText('No')).toHaveAttribute('data-tone', 'high');
    expect(within(row).getByText(/Classical key exchange only/)).toBeInTheDocument();
  });

  it('renders handshake and certificate details', () => {
    render(<TlsReadinessCard tls={tls({ cert: cert({ autoRenewSignal: true }) })} />);

    expect(screen.getByText('example.com:443')).toBeInTheDocument();
    expect(screen.getByText('TLSv1.3')).toBeInTheDocument();
    expect(screen.getByText('X25519')).toBeInTheDocument();
    expect(screen.getByText('EC 256-bit (prime256v1)')).toBeInTheDocument();
    expect(screen.getByText("C=US, O=Let's Encrypt, CN=E6")).toBeInTheDocument();
    expect(screen.getByText('In 63 days')).toBeInTheDocument();
    expect(screen.getByText('90 days (max allowed 200)')).toBeInTheDocument();
    expect(screen.getByText(/Renewal looks automated/)).toBeInTheDocument();
    expect(screen.queryByText(/TLS check incomplete/)).not.toBeInTheDocument();
  });

  it('formats an RSA key without a curve and hides auto-renew when absent', () => {
    render(
      <TlsReadinessCard
        tls={tls({ cert: cert({ keyType: 'RSA', keyBits: 2048, curve: undefined }) })}
      />,
    );
    expect(screen.getByText('RSA 2048-bit')).toBeInTheDocument();
    expect(screen.queryByText('Auto-renew')).not.toBeInTheDocument();
  });

  it('shows the false and free-text auto-renew signals', () => {
    const { unmount } = render(
      <TlsReadinessCard tls={tls({ cert: cert({ autoRenewSignal: false }) })} />,
    );
    expect(screen.getByText(/No automation signal/)).toBeInTheDocument();
    unmount();

    render(
      <TlsReadinessCard
        tls={tls({ cert: cert({ autoRenewSignal: 'ACME issuer (Let’s Encrypt)' }) })}
      />,
    );
    expect(screen.getByText('ACME issuer (Let’s Encrypt)')).toBeInTheDocument();
  });

  it.each([
    [-3, 'Expired 3 days ago'],
    [0, 'Expires today'],
    [1, 'In 1 day'],
    [10, 'In 10 days'],
  ])('formats %i days until expiry as "%s"', (days, text) => {
    render(<TlsReadinessCard tls={tls({ cert: cert({ daysUntilExpiry: days }) })} />);
    expect(screen.getByText(text)).toBeInTheDocument();
  });

  it('flags a lifetime above the current maximum', () => {
    render(
      <TlsReadinessCard tls={tls({ cert: cert({ lifetimeDays: 397, maxLifetimeDays: 200 }) })} />,
    );
    expect(screen.getByText(/397 days \(max allowed 200\)/)).toHaveTextContent(
      'exceeds current limit',
    );
  });

  it('handles a missing certificate', () => {
    render(<TlsReadinessCard tls={tls({ cert: undefined, keyExchangeGroup: undefined })} />);
    expect(screen.getByText('Certificate details not available.')).toBeInTheDocument();
    expect(screen.getByText('Not reported')).toBeInTheDocument();
    expect(screen.queryByText('Issuer')).not.toBeInTheDocument();
  });

  it('shows tls.error without failing styling and keeps the not-tested badge', () => {
    render(
      <TlsReadinessCard
        tls={tls({
          version: '',
          pqHybrid: 'unknown',
          keyExchangeGroup: undefined,
          cert: undefined,
          error: 'handshake timed out',
        })}
      />,
    );
    expect(screen.getByRole('status')).toHaveTextContent(
      'TLS check incomplete: handshake timed out',
    );
    expect(screen.getByText('—')).toBeInTheDocument();
    expect(within(pqRow()).getByText('Not tested')).toBeInTheDocument();
  });

  it('shows the Chrome P-256 CA distrust row when reported by the API', () => {
    const { rerender } = render(<TlsReadinessCard tls={tls({ chromeP256Distrust: false })} />);
    expect(screen.getByText('Chrome P-256 CA')).toBeInTheDocument();
    expect(screen.getByText('OK')).toHaveAttribute('data-tone', 'mint');

    rerender(
      <TlsReadinessCard tls={tls({ chromeP256Distrust: true, leafOutlivesCutoff: false })} />,
    );
    expect(screen.getByText('Renew off P-256')).toHaveAttribute('data-tone', 'high');

    rerender(
      <TlsReadinessCard tls={tls({ chromeP256Distrust: true, leafOutlivesCutoff: true })} />,
    );
    expect(screen.getByText('Action needed')).toHaveAttribute('data-tone', 'crit');
  });
});
