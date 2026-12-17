// @vitest-environment jsdom
import { randomBytes } from 'node:crypto';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ReportActions } from '@/components/ReportActions';
import { ReportView } from '@/components/ReportView';
import { buildAllFixPrompts } from '@/lib/ui/fixPrompt';
import { reportFilename, reportToJson, reportToMarkdown } from '@/lib/ui/exportReport';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import { createShareLink } from '@/lib/ui/scanService';
import type { ScanReport } from '@/lib/ui/types';

const ID = 'AbCdEfGhIjKlMnOpQrStUv';
const TOKEN = `${randomBytes(18).toString('base64url')}.${randomBytes(12).toString('base64url')}`;
const report = (): ScanReport => buildMockScanReport('https://example.com/');

function mockFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  const fn = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) =>
    handler(String(url), init),
  );
  vi.stubGlobal('fetch', fn);
  return fn;
}
const created = () =>
  Response.json(
    { success: true, id: ID, path: `/r/${ID}`, expiresAt: '2027-01-08T12:00:00.000Z' },
    { status: 201 },
  );

beforeEach(() => {
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Create share link', () => {
  it('is offered only when the scan response carried a share token', () => {
    const { rerender } = render(<ReportActions report={report()} />);
    expect(screen.queryByRole('button', { name: /create share link/i })).toBeNull();
    rerender(<ReportActions report={report()} shareToken={TOKEN} />);
    expect(screen.getByRole('button', { name: /create share link/i })).toBeInTheDocument();
  });

  it('sends only the token on click, shows the link, the 30-day note and a copy button', async () => {
    const fetchFn = mockFetch(() => created());
    render(<ReportActions report={report()} shareToken={TOKEN} />);
    expect(fetchFn).not.toHaveBeenCalled(); // nothing is public or sent before the click
    fireEvent.click(screen.getByRole('button', { name: /create share link/i }));
    const input = (await screen.findByLabelText('Share link')) as HTMLInputElement;
    expect(input.value).toBe(`${window.location.origin}/r/${ID}`);
    expect(screen.getByTestId('share-panel')).toHaveTextContent(/anyone with this link/i);
    expect(screen.getByTestId('share-panel')).toHaveTextContent(/January 8, 2027/);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const [url, init] = fetchFn.mock.calls[0];
    expect(String(url)).toBe('/api/share');
    expect(JSON.parse(String(init?.body))).toEqual({ shareToken: TOKEN });

    fireEvent.click(screen.getByRole('button', { name: 'Copy link' }));
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith(input.value));
  });

  it('offers Share on X only once the link exists, as a plain new-tab link', async () => {
    mockFetch(() => created());
    render(<ReportActions report={report()} shareToken={TOKEN} />);
    expect(screen.queryByTestId('share-on-x')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /create share link/i }));
    const link = await screen.findByTestId('share-on-x');
    expect(link.tagName).toBe('A');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    const href = new URL(link.getAttribute('href')!);
    expect(`${href.origin}${href.pathname}`).toBe('https://x.com/intent/post');
    expect(href.searchParams.get('url')).toBe(`${window.location.origin}/r/${ID}`);
    expect(href.searchParams.get('text')).not.toMatch(/undefined|null|NaN|n\/a/i);
    expect(href.searchParams.get('text')).not.toContain('example.com');
  });

  it('shows the server message on failure and lets the user retry', async () => {
    let first = true;
    mockFetch(() => {
      if (first) {
        first = false;
        return Response.json({ success: false, error: 'x', code: 'SHARE_LIMIT' }, { status: 429 });
      }
      return created();
    });
    render(<ReportActions report={report()} shareToken={TOKEN} />);
    fireEvent.click(screen.getByRole('button', { name: /create share link/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/limit reached/i);
    fireEvent.click(screen.getByRole('button', { name: /create share link/i }));
    expect(await screen.findByLabelText('Share link')).toBeInTheDocument();
  });

  it('moves focus to the link when it is created, announces it, and says it cannot be revoked', async () => {
    mockFetch(() => created());
    render(<ReportActions report={report()} shareToken={TOKEN} />);
    fireEvent.click(screen.getByRole('button', { name: /create share link/i }));
    const input = await screen.findByLabelText('Share link');
    await waitFor(() => expect(input).toHaveFocus());
    const panel = screen.getByTestId('share-panel');
    expect(panel).toHaveAttribute('role', 'status');
    expect(panel).toHaveAttribute('aria-live', 'polite');
    expect(panel).toHaveTextContent(/cannot revoke it yourself/i);
  });

  it('a replaced result and a stale handle get a clear message', async () => {
    mockFetch(() => Response.json({ success: false, code: 'SHARE_REPLACED' }, { status: 410 }));
    expect(await createShareLink(TOKEN)).toMatchObject({
      ok: false,
      message: /replaced by a newer scan/,
    });
    mockFetch(() => Response.json({ success: false, code: 'INVALID_SHARE' }, { status: 400 }));
    expect(await createShareLink(TOKEN)).toMatchObject({ ok: false, message: /out of date/ });
  });

  it('maps a network failure and an expired result to friendly messages', async () => {
    mockFetch(() => {
      throw new Error('offline');
    });
    expect(await createShareLink(TOKEN)).toMatchObject({ ok: false, message: /Could not reach/ });
    mockFetch(() => Response.json({ success: false, code: 'SHARE_EXPIRED' }, { status: 410 }));
    expect(await createShareLink(TOKEN)).toMatchObject({
      ok: false,
      message: /Scan the site again/,
    });
  });

  it('does not trust a path that is not /r/<id>', async () => {
    mockFetch(() => Response.json({ success: true, path: 'https://evil.test/x', expiresAt: '' }));
    expect((await createShareLink(TOKEN)).ok).toBe(false);
  });

  it('is not shown on a sample report or on a shared page', () => {
    const { rerender } = render(<ReportView report={report()} mock shareToken={TOKEN} />);
    expect(screen.queryByRole('button', { name: /create share link/i })).toBeNull();
    rerender(<ReportView report={report()} shared shareToken={TOKEN} />);
    expect(screen.queryByRole('button', { name: /create share link/i })).toBeNull();
    expect(screen.getByText('Shared report')).toBeInTheDocument();
  });

  it('shows the button on a live result', () => {
    render(<ReportView report={report()} shareToken={TOKEN} />);
    expect(screen.getByRole('button', { name: /create share link/i })).toBeInTheDocument();
  });
});

describe('Copy AI fix prompt (one combined prompt)', () => {
  it('copies one prompt that covers every security finding and AI-readiness check, by severity', async () => {
    const r = report();
    render(<ReportActions report={r} />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy AI fix prompt' }));
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(1));
    const text = vi.mocked(navigator.clipboard.writeText).mock.calls[0][0];
    expect(text).toBe(buildAllFixPrompts(r));
  });

  it('orders critical before high before medium, with AI checks ranked between (fail=high, warn=medium)', () => {
    const r = report();
    r.findings = [
      { ...r.findings[0], id: 'm', severity: 'medium', title: 'MEDIUM-FINDING' },
      { ...r.findings[0], id: 'c', severity: 'critical', title: 'CRIT-FINDING' },
      { ...r.findings[0], id: 'i', severity: 'info', title: 'INFO-FINDING' },
      { ...r.findings[0], id: 'h', severity: 'high', title: 'HIGH-FINDING' },
    ];
    r.aiReadiness = {
      ...r.aiReadiness!,
      checks: [
        { id: 'w', label: 'AI-WARN', status: 'warn', detail: 'warn fix' },
        { id: 'f', label: 'AI-FAIL', status: 'fail', detail: 'fail fix' },
        { id: 'p', label: 'AI-PASS', status: 'pass', detail: 'fine' },
      ],
    };
    const text = buildAllFixPrompts(r);
    const at = (s: string) => text.indexOf(s);
    expect(at('CRIT-FINDING')).toBeGreaterThan(-1);
    expect(at('CRIT-FINDING')).toBeLessThan(at('HIGH-FINDING'));
    expect(at('HIGH-FINDING')).toBeLessThan(at('AI-FAIL')); // security first on a tie
    expect(at('AI-FAIL')).toBeLessThan(at('MEDIUM-FINDING'));
    expect(at('MEDIUM-FINDING')).toBeLessThan(at('AI-WARN'));
    expect(text).not.toContain('INFO-FINDING');
    expect(text).not.toContain('AI-PASS');
    expect(text).toContain('Items to fix (5)');
  });

  it('says so when there is nothing to fix', () => {
    const r = report();
    r.findings = [];
    r.aiReadiness = { ...r.aiReadiness!, checks: [] };
    expect(buildAllFixPrompts(r)).toContain('No security findings or AI-readiness checks');
  });
});

describe('Export', () => {
  let saved: { name: string; blob: Blob }[];
  beforeEach(() => {
    saved = [];
    URL.createObjectURL = (blob: Blob) => {
      saved.push({ name: '', blob });
      return 'blob:test';
    };
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      saved[saved.length - 1].name = this.download;
    });
  });

  it('Download Markdown saves shipbadge-<host>.md with the report and the fix prompt', async () => {
    const r = report();
    render(<ReportActions report={r} />);
    fireEvent.click(screen.getByRole('button', { name: /download markdown/i }));
    expect(saved).toHaveLength(1);
    expect(saved[0].name).toBe('shipbadge-example.com.md');
    expect(saved[0].blob.type).toContain('text/markdown');
    const text = await saved[0].blob.text();
    expect(text).toBe(reportToMarkdown(r));
  });

  it('Download JSON saves the report object as JSON', async () => {
    const r = report();
    render(<ReportActions report={r} />);
    fireEvent.click(screen.getByRole('button', { name: /download json/i }));
    expect(saved[0].name).toBe('shipbadge-example.com.json');
    expect(JSON.parse(await saved[0].blob.text())).toEqual(JSON.parse(reportToJson(r)));
  });

  it('the Markdown has the host, scores, severity-ordered findings with fixes and the combined prompt', () => {
    const r = report();
    const md = reportToMarkdown(r);
    expect(md).toMatch(/^# Shipbadge report: example\.com/);
    expect(md).toContain(`**${r.summary.score}/100**`);
    expect(md).toContain('## Security findings');
    expect(md).toContain('## AI-readiness');
    expect(md).toContain('**Fix:**');
    expect(md).toContain('## Fix prompt for your AI coding tool');
    expect(md).toContain(buildAllFixPrompts(r));
    const sev = [...md.matchAll(/### \d+\. \[(\w+)\]/g)].map((m) => m[1]);
    const rank = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
    expect(sev.map((s) => rank.indexOf(s))).toEqual([...sev.map((s) => rank.indexOf(s))].sort());
  });

  it('brackets, parentheses and angle brackets in text from the site cannot make a link', () => {
    const r = report();
    r.findings = [
      {
        ...r.findings[0],
        title: 'Title [click](https://evil.example)',
        location: '/x[a](javascript:alert(1))<img>',
      },
    ];
    const md = reportToMarkdown(r);
    expect(md).toContain('Title \\[click\\]\\(https://evil.example\\)');
    expect(md).toContain('/x\\[a\\]\\(javascript:alert\\(1\\)\\)\\<img\\>');
  });

  it('evidence containing backticks cannot break out of its code fence', () => {
    const r = report();
    r.findings = [{ ...r.findings[0], evidence: 'a ``` b ````` c' }];
    const md = reportToMarkdown(r);
    expect(md).toContain('``````text');
  });

  it('file names are safe whatever the host looks like', () => {
    const r = report();
    r.meta.targetUrl = 'https://sub.exa_mple.com:8443/';
    expect(reportFilename(r, 'md')).toBe('shipbadge-sub.exa-mple.com-8443.md');
  });
});

describe('Sample report (made-up findings)', () => {
  let saved: Blob[];
  beforeEach(() => {
    saved = [];
    URL.createObjectURL = (blob: Blob) => {
      saved.push(blob);
      return 'blob:test';
    };
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  });

  // The visitor's typed URL ends up in the sample, so it must never read as a real result.
  const sample = (): ScanReport => buildMockScanReport('https://my-real-app.example/');
  // The same data as a live result would carry it: without the sample's own "Demo data" line.
  const live = (): ScanReport => {
    const r = sample();
    r.disclaimers = r.disclaimers.filter((d) => !d.startsWith('Demo data'));
    return r;
  };

  it('shows no "Copy AI fix prompt" button, but keeps the JSON copy and the downloads', () => {
    render(<ReportView report={sample()} mock />);
    expect(screen.getByText('Sample report')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /copy AI fix prompt/i })).toBeNull();
    expect(screen.getByRole('button', { name: 'Copy JSON' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /download markdown/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /download json/i })).toBeInTheDocument();
  });

  it('a real result still offers the fix prompt', () => {
    render(<ReportView report={live()} />);
    expect(screen.getByText('Live result')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy AI fix prompt' })).toBeInTheDocument();
  });

  it('its Markdown is labelled as a sample near the top and carries no fix prompt', () => {
    const r = sample();
    const md = reportToMarkdown(r, { sample: true });
    const top = md.split('\n').slice(0, 4).join('\n');
    expect(top).toContain('# Shipbadge sample report: my-real-app.example');
    expect(top).toMatch(/Sample report with made-up findings/);
    expect(top).toMatch(/no fix prompt/);
    expect(md).not.toContain('## Fix prompt for your AI coding tool');
    expect(md).not.toContain(buildAllFixPrompts(r));
    expect(md).not.toContain('Fix everything Shipbadge found');
    expect(md).not.toContain('BEGIN UNTRUSTED SCAN DATA');
    // The rest of the report is still there.
    expect(md).toContain('## Security findings');
  });

  it('Download Markdown on a sample saves the labelled version without the prompt', async () => {
    const r = sample();
    render(<ReportView report={r} mock />);
    fireEvent.click(screen.getByRole('button', { name: /download markdown/i }));
    const text = await saved[0].text();
    expect(text).toBe(reportToMarkdown(r, { sample: true }));
    expect(text).not.toContain('Fix everything Shipbadge found');
  });

  it('Download Markdown on a real result is unchanged: no sample notice, with the prompt', async () => {
    const r = live();
    render(<ReportView report={r} />);
    fireEvent.click(screen.getByRole('button', { name: /download markdown/i }));
    const text = await saved[0].text();
    expect(text).toBe(reportToMarkdown(r));
    expect(text).toMatch(/^# Shipbadge report: my-real-app\.example/);
    expect(text).not.toMatch(/sample report/i);
    expect(text).toContain(buildAllFixPrompts(r));
  });

  it('its JSON is marked as demo data with made-up findings by its own disclaimers', async () => {
    const r = sample();
    render(<ReportView report={r} mock />);
    fireEvent.click(screen.getByRole('button', { name: /download json/i }));
    const json = JSON.parse(await saved[0].text()) as ScanReport;
    expect(json).toEqual(JSON.parse(reportToJson(r)));
    expect(json.disclaimers).toContainEqual(
      expect.stringMatching(/^Demo data: .*made-up findings/),
    );

    fireEvent.click(screen.getByRole('button', { name: 'Copy JSON' }));
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledTimes(1));
    const copied = JSON.parse(vi.mocked(navigator.clipboard.writeText).mock.calls[0][0]);
    expect(copied.disclaimers).toContainEqual(expect.stringMatching(/made-up findings/));
  });
});
