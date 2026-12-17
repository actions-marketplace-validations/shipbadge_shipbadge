// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import ScanClient from '@/components/ScanClient';
import { SCAN_HANDOFF_KEY, runFreeQuickScan } from '@/lib/ui/scanService';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import type { ScanUiError } from '@/lib/ui/types';

const nav = vi.hoisted(() => ({ search: '' }));

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(nav.search),
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/scan',
}));

vi.mock('@/lib/ui/scanService', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/ui/scanService')>();
  return { ...actual, runFreeQuickScan: vi.fn() };
});

const runScan = vi.mocked(runFreeQuickScan);

const renderPage = (search = '') => {
  nav.search = search;
  return render(<ScanClient />);
};

const okReport = (url = 'https://my-app.example/') => ({
  ok: true as const,
  report: buildMockScanReport(url),
  cached: false,
});

const startScan = (url = 'https://my-app.example') => {
  fireEvent.change(screen.getByRole('textbox'), { target: { value: url } });
  fireEvent.click(screen.getByRole('button', { name: /Run free quick scan/i }));
};

const failWith = (error: ScanUiError) => runScan.mockResolvedValue({ ok: false, error });

/** The MUI Alert that carries a scan error. */
const findScanAlert = async (text: RegExp) =>
  (await screen.findByText(text)).closest('[role="alert"]') as HTMLElement;

describe('ScanClient (the /scan page)', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  afterEach(() => {
    runScan.mockReset();
  });

  it('renders the scan form and a sample report for ?demo=1, without running a scan', async () => {
    renderPage('demo=1');

    expect(screen.getByRole('heading', { name: /Scan your AI-built app/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Run free quick scan/i })).toBeInTheDocument();
    expect(await screen.findByText(/Exposure score 33\/100/)).toBeInTheDocument();
    expect(screen.getByText('Sample report')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /TLS & quantum readiness/ })).toBeInTheDocument();
    expect(screen.getByText(/· sample report/)).toBeInTheDocument();
    expect(screen.getByText(/For AI agents/i)).toBeInTheDocument();
    expect(runScan).not.toHaveBeenCalled();
  });

  it('starts idle with a friendly note, the free-scan limit and no pricing or coming-soon text', () => {
    renderPage();

    expect(screen.queryByText(/Exposure score/)).not.toBeInTheDocument();
    expect(screen.getByText('Free quick scan · read-only')).toBeInTheDocument();
    expect(screen.getByText('10 free scans a day')).toBeInTheDocument();
    const text = document.body.textContent ?? '';
    expect(text).not.toMatch(/\$\d|coming soon|token sale|airdrop|mailto:|twitter\.com\/|t\.me\//i);
  });

  it('offers "Try again" after a target timeout and re-runs the scan', async () => {
    failWith({
      kind: 'timeout',
      message: 'The site took too long to respond. Try the scan again in a moment.',
    });
    renderPage();

    startScan('slow.example');
    const alert = await findScanAlert(/took too long to respond/);
    expect(alert.className).toMatch(/Warning/);

    runScan.mockResolvedValue(okReport('https://slow.example/'));
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));

    expect(await screen.findByText('Live result')).toBeInTheDocument();
    expect(runScan).toHaveBeenCalledTimes(2);
    expect(runScan).toHaveBeenLastCalledWith('slow.example');
  });

  it('shows progress while scanning, then the live report', async () => {
    let resolve!: (value: Awaited<ReturnType<typeof runFreeQuickScan>>) => void;
    runScan.mockReturnValue(new Promise((r) => (resolve = r)));
    renderPage();

    startScan();

    expect(runScan).toHaveBeenCalledWith('https://my-app.example');
    expect(await screen.findByRole('button', { name: 'Scanning…' })).toBeDisabled();
    expect(screen.getByText(/Fetching pages and running passive rules/)).toBeInTheDocument();
    expect(screen.getByRole('textbox')).toBeDisabled();

    const report = buildMockScanReport('https://my-app.example/');
    resolve({
      ok: true,
      report: { ...report, tls: { ...report.tls!, pqHybrid: true } },
      cached: false,
    });

    expect(await screen.findByText('Live result')).toBeInTheDocument();
    expect(screen.queryByText('Sample report')).not.toBeInTheDocument();
    expect(screen.queryByTestId('cached-note')).not.toBeInTheDocument();
    expect(screen.getByText('Yes')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Run free quick scan/i })).toBeEnabled();
  });

  it('shows a "cached result from N minutes ago" note when the report was cached', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-12-09T12:00:00.000Z'));
    try {
      runScan.mockResolvedValue({
        ...okReport(),
        cached: true,
        cachedAt: '2026-12-09T11:53:00.000Z',
      });
      renderPage();

      startScan();

      const note = await screen.findByTestId('cached-note');
      expect(screen.getByText('Cached result')).toBeInTheDocument();
      expect(screen.queryByText('Live result')).not.toBeInTheDocument();
      expect(note).toHaveTextContent('Cached result from 7 minutes ago');
      expect(note).toHaveTextContent('did not use one of your free scans');
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps the cached label even without a timestamp', async () => {
    runScan.mockResolvedValue({ ...okReport(), cached: true });
    renderPage();
    startScan();
    expect(await screen.findByText('Cached result')).toBeInTheDocument();
    expect(screen.queryByText('Live result')).not.toBeInTheDocument();
  });

  it('words a cached example scan as refreshed daily, not as a recent scan of the user', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-12-09T12:00:00.000Z'));
    try {
      runScan.mockResolvedValue({
        ok: true,
        report: buildMockScanReport('https://example.com/'),
        cached: true,
        cachedAt: '2026-12-08T10:00:00.000Z',
      });
      renderPage();
      startScan('example.com');

      const note = await screen.findByTestId('cached-note');
      expect(note).toHaveTextContent('Example scan, refreshed daily.');
      expect(note).toHaveTextContent('Last refreshed 1 day ago');
      expect(note).not.toHaveTextContent('recent scan');
    } finally {
      vi.useRealTimers();
    }
  });

  it('scrolls a new result into view and focuses its heading, but not on the initial ?demo=1 load', async () => {
    const scrollIntoView = vi.fn();
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
      configurable: true,
      value: scrollIntoView,
    });
    try {
      const first = renderPage('demo=1');
      expect(await screen.findByText(/Exposure score 33\/100/)).toBeInTheDocument();
      expect(scrollIntoView).not.toHaveBeenCalled();
      first.unmount();

      runScan.mockResolvedValue(okReport());
      renderPage();
      startScan();

      await waitFor(() => expect(scrollIntoView).toHaveBeenCalledTimes(1));
      expect(scrollIntoView).toHaveBeenCalledWith({ behavior: 'smooth', block: 'start' });
      const heading = document.getElementById('dl-report-heading');
      expect(heading).not.toBeNull();
      expect(document.activeElement).toBe(heading);
    } finally {
      delete (HTMLElement.prototype as { scrollIntoView?: unknown }).scrollIntoView;
    }
  });

  it('offers a sample report when the scanner is unavailable', async () => {
    failWith({ kind: 'backend_unavailable', message: 'The scanner is temporarily unavailable.' });
    renderPage();

    startScan('my-app.example/path');

    const alert = await findScanAlert(/The scanner is temporarily unavailable/);
    expect(alert.className).toMatch(/Info/);

    fireEvent.click(screen.getByRole('button', { name: 'View sample' }));

    expect(await screen.findByText('Sample report')).toBeInTheDocument();
    expect(screen.queryByText(/temporarily unavailable/)).not.toBeInTheDocument();
    expect(screen.getByText('https://my-app.example/path')).toBeInTheDocument();
  });

  it('shows the daily limit as a warning with the time until reset', async () => {
    failWith({
      kind: 'rate_limit',
      message: 'Free scan limit reached. Try again tomorrow.',
      retryAfterSeconds: 16023,
    });
    renderPage();

    startScan();

    const alert = await findScanAlert(/Free scan limit reached/);
    expect(alert).toHaveTextContent(
      'Free scan limit reached. Try again tomorrow. Your limit resets in about 4h 27m.',
    );
    expect(alert).not.toHaveTextContent('16023');
    expect(alert.className).toMatch(/Warning/);
    expect(screen.queryByRole('button', { name: 'View sample' })).not.toBeInTheDocument();
  });

  it('words the short burst limit differently and offers "Try again"', async () => {
    failWith({
      kind: 'rate_limit_burst',
      message: 'Too many requests. Wait a few seconds and try again.',
      retryAfterSeconds: 10,
    });
    renderPage();

    startScan();

    const alert = await findScanAlert(/Wait a few seconds/);
    expect(alert).toHaveTextContent('Retry in about 10s');
    expect(alert).not.toHaveTextContent(/tomorrow|resets/);
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });

  it('shows a busy scanner as info and other errors as errors without a retry hint', async () => {
    failWith({ kind: 'busy', message: 'The scanner is busy right now.', retryAfterSeconds: 5 });
    const { unmount } = renderPage();
    startScan();
    const busy = await findScanAlert(/scanner is busy/);
    expect(busy.className).toMatch(/Info/);
    unmount();

    failWith({ kind: 'invalid_url', message: 'Enter a valid public URL.', retryAfterSeconds: 0 });
    renderPage();
    startScan('nope');
    const alert = await findScanAlert(/Enter a valid public URL/);
    expect(alert).not.toHaveTextContent('Retry');
    expect(alert.className).toMatch(/Error/);
  });

  it.each([
    ['rate_limit', 'Free scan limit reached. Try again tomorrow.', 16023, /resets in about 4h 27m/],
    ['target_limit', "This site has reached today's scan limit.", 3600, /limit resets in about 1h/],
    [
      'rate_limit_burst',
      'Too many requests. Wait a few seconds and try again.',
      10,
      /Retry in about 10s/,
    ],
    ['busy', 'The scanner is busy right now.', 5, /Retry in about 5s/],
  ] as const)(
    'the %s message says why, when to retry, offers cached examples and the 10-minute cache',
    async (kind, message, wait, whenRe) => {
      failWith({ kind, message, retryAfterSeconds: wait });
      renderPage();
      startScan();
      const alert = await findScanAlert(new RegExp(message.slice(0, 18)));
      expect(alert).toHaveTextContent(whenRe);
      const help = screen.getByTestId('busy-help');
      expect(help).toHaveTextContent(/not a finding|network|within a few seconds|used/);
      expect(help).toHaveTextContent('Home-page results are normally cached for 10 minutes');
      expect(alert.textContent).not.toMatch(/RATE_LIMITED|TARGET_LIMIT|SCANNER_BUSY|BURST/);
      const withExamples = kind === 'target_limit' || kind === 'busy';
      if (!withExamples) {
        // refused before the cache is looked at: no example chips, and no promise they are free
        expect(help).not.toHaveTextContent('example');
        expect(screen.queryByRole('button', { name: 'example.com' })).not.toBeInTheDocument();
        return;
      }
      expect(help).toHaveTextContent('usually served from the cache');
      expect(help).not.toHaveTextContent(/already scanned/);
      // each example is a real button; choosing one starts a scan of it
      runScan.mockResolvedValue(okReport('https://example.com/'));
      fireEvent.click(screen.getByRole('button', { name: 'example.com' }));
      await waitFor(() => expect(runScan).toHaveBeenLastCalledWith('https://example.com/'));
    },
  );

  it("a busy answer for the service's daily capacity says so, and when live scans start again", async () => {
    failWith({
      kind: 'busy',
      message: "Today's live scan capacity for everyone has been used.",
      retryAfterSeconds: 7200,
      busyReason: 'daily_capacity',
    });
    renderPage();
    startScan();
    const alert = await findScanAlert(/live scan capacity/);
    expect(alert).toHaveTextContent('Live scans start again in about 2h (midnight UTC)');
    expect(screen.getByTestId('busy-help')).toHaveTextContent('limited number of live scans a day');
    expect(screen.getByTestId('busy-help')).not.toHaveTextContent(/scans are running at once/);
  });

  it('without a Retry-After the busy message still says when to try again', async () => {
    failWith({ kind: 'busy', message: 'The scanner is busy right now.' });
    renderPage();
    startScan();
    expect(await findScanAlert(/scanner is busy/)).toHaveTextContent(
      'Please try again in a little while.',
    );
  });

  it('shows a stale report with the time it was completed and the scan-limit sentence', async () => {
    runScan.mockResolvedValue({
      ...okReport(),
      cached: true,
      cachedAt: '2026-12-10T08:30:00.000Z',
      stale: true,
    });
    renderPage();
    startScan();
    const note = await screen.findByTestId('stale-note');
    expect(screen.getByText('Stale result')).toBeInTheDocument();
    expect(screen.queryByText('Live result')).not.toBeInTheDocument();
    expect(note).toHaveTextContent(
      /^Showing the latest result from .+\. This site has reached today's scan limit\.$/,
    );
    expect(screen.queryByTestId('cached-note')).not.toBeInTheDocument();
  });

  it('starts a scan once for a URL handed over through sessionStorage, then removes it', async () => {
    runScan.mockResolvedValue(okReport());
    window.sessionStorage.setItem(
      SCAN_HANDOFF_KEY,
      JSON.stringify({ scanUrl: 'https://my-app.example/' }),
    );

    const first = renderPage();

    expect(await screen.findByText('Live result')).toBeInTheDocument();
    expect(screen.getByRole('textbox')).toHaveValue('https://my-app.example/');
    expect(runScan).toHaveBeenCalledTimes(1);
    expect(runScan).toHaveBeenCalledWith('https://my-app.example/');
    expect(window.sessionStorage.getItem(SCAN_HANDOFF_KEY)).toBeNull();
    first.unmount();

    // A reload (a fresh mount) finds nothing to run.
    renderPage();
    expect(runScan).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('textbox')).toHaveValue('');
  });

  it('never auto-runs from a URL parameter: ?url= only pre-fills the box', async () => {
    renderPage('url=https%3A%2F%2Fvictim.example%2F&scan=1&autorun=1&auto=true');

    await waitFor(() => expect(screen.getByRole('textbox')).toHaveValue('https://victim.example/'));
    expect(runScan).not.toHaveBeenCalled();
    expect(screen.queryByText(/Scanning/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Run free quick scan/i })).toBeEnabled();
  });

  it('ignores a handoff entry that is not a scannable URL', () => {
    window.sessionStorage.setItem(SCAN_HANDOFF_KEY, JSON.stringify({ scanUrl: 42 }));
    renderPage();
    expect(runScan).not.toHaveBeenCalled();
    expect(screen.getByRole('textbox')).toHaveValue('');
  });

  it('shows the host being scanned, or the raw input when it is not a URL', async () => {
    runScan.mockReturnValue(new Promise(() => {}));
    const { unmount } = renderPage();

    startScan('my-app.example/path');
    expect(await screen.findByText('Scanning my-app.example…')).toBeInTheDocument();
    unmount();

    renderPage();
    startScan('http://');
    expect(await screen.findByText('Scanning http://…')).toBeInTheDocument();
  });

  it('includes the agents section and no pricing section', () => {
    renderPage();

    expect(
      screen.getByRole('heading', { name: 'Your coding agent can scan before it deploys.' }),
    ).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Start free.' })).not.toBeInTheDocument();
  });

  it('populates the URL input and triggers a scan when an example chip is clicked', async () => {
    runScan.mockResolvedValue(okReport('https://expired.badssl.com/'));
    renderPage();

    fireEvent.click(
      screen.getByRole('button', { name: 'Scan example expired.badssl.com (Expired cert)' }),
    );

    expect(screen.getByRole('textbox')).toHaveValue('https://expired.badssl.com/');
    await waitFor(() => expect(runScan).toHaveBeenCalledWith('https://expired.badssl.com/'));
    expect(await screen.findByText('Live result')).toBeInTheDocument();
  });
});
