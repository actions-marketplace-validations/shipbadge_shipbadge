// @vitest-environment jsdom
import { fireEvent, render, screen, within } from '@testing-library/react';
import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AiReadinessCard, badgeEmbedSnippet } from '@/components/AiReadinessCard';
import { ReportView } from '@/components/ReportView';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import { buildAiFixPrompt } from '@/lib/ui/fixPrompt';
import { runFreeQuickScan } from '@/lib/ui/scanService';
import { SITE_URL } from '@/lib/site';
import { badgeWidth } from '@/lib/badge/svg';
import type { AiReadiness } from '@/lib/ui/types';

const ai = (over: Partial<AiReadiness> = {}): AiReadiness => ({
  ...buildMockScanReport('https://example.com/').aiReadiness!,
  ...over,
});
// Built at runtime: no token-shaped literal in the repository.
const TOKEN = `${randomBytes(18).toString('base64url')}.${randomBytes(12).toString('base64url')}`;

afterEach(() => vi.restoreAllMocks());

describe('AiReadinessCard', () => {
  it('shows the ring, seven rows with a status each, expandable detail and the bot chips', () => {
    render(<AiReadinessCard ai={ai()} securityScore={42} />);
    expect(screen.getByRole('img', { name: 'AI-ready score 70 out of 100' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /AI-ready 70\/100/ })).toBeInTheDocument();

    const rows = screen
      .getAllByRole('listitem')
      .filter((li) => li.dataset.testid?.startsWith('ai-check-'));
    expect(rows).toHaveLength(7);
    expect(rows.map((r) => r.dataset.status)).toEqual([
      'warn',
      'warn',
      'pass',
      'pass',
      'warn',
      'n/a',
      'n/a',
    ]);
    // Status is text, not just colour or icon.
    expect(within(rows[2]).getByText('Pass')).toBeInTheDocument();
    expect(within(rows[5]).getByText('N/A')).toBeInTheDocument();
    // One-line explanation plus an expandable "What we saw".
    expect(within(rows[1]).getByText(/No llms\.txt found/)).toBeInTheDocument();
    const summary = within(rows[1]).getByText('What we saw');
    expect(summary.tagName).toBe('SUMMARY');
    expect(within(rows[5]).queryByText('What we saw')).toBeNull();

    const chips = within(screen.getByTestId('ai-bots')).getAllByRole('listitem');
    expect(chips).toHaveLength(7);
    expect(chips.find((c) => c.dataset.bot === 'GPTBot')).toHaveTextContent('blocked');
    expect(chips.find((c) => c.dataset.bot === 'ClaudeBot')).toHaveTextContent('unspecified');
    expect(chips.find((c) => c.dataset.bot === '*')).toHaveTextContent('All other bots');
    expect(screen.getByText(/Blocking AI bots is a valid choice/)).toBeInTheDocument();
  });

  it('below 80/80: the "reach 80/80" note, no badge', () => {
    render(
      <AiReadinessCard
        ai={ai({ score: 90 })}
        securityScore={60}
        badge={{ token: TOKEN, expiresAt: '' }}
        blockers={['scores']}
      />,
    );
    expect(screen.getByTestId('ai-badge-note')).toHaveTextContent(/Reach 80\/80/);
    expect(screen.queryByTestId('ai-badge')).toBeNull();
  });

  it('at 80/80 with a token: preview image, embed snippet and a copy button', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    render(
      <AiReadinessCard
        ai={ai({ score: 92 })}
        securityScore={97}
        badge={{ token: TOKEN, expiresAt: '2027-01-01T00:00:00.000Z' }}
        host="example.com"
      />,
    );

    const box = screen.getByTestId('ai-badge');
    const img = within(box).getByRole('img', {
      name: 'Shipbadge · agent-ready · AI 92 · Security 97 · example.com',
    });
    expect(img).toHaveAttribute('src', `/badge/${TOKEN}.svg`);

    const snippet = screen.getByTestId('ai-badge-snippet').textContent!;
    expect(snippet).toBe(badgeEmbedSnippet(TOKEN, { ai: 92, security: 97, host: 'example.com' }));
    // the image is wrapped in a link to the verify page, and sized for the host-bearing SVG
    expect(snippet).toContain(`<a href="${SITE_URL}/badge/${TOKEN}"><img `);
    expect(snippet).toContain(
      `width="${badgeWidth({ ai: 92, security: 97, host: 'example.com' })}"`,
    );
    expect(snippet).toMatch(
      new RegExp(
        `^<a href="${SITE_URL}/badge/${TOKEN}"><img src="${SITE_URL}/badge/${TOKEN}\\.svg" alt="Shipbadge agent-ready badge" width="\\d+" height="22"></a>$`,
      ),
    );
    fireEvent.click(within(box).getByRole('button', { name: /Copy badge embed/ }));
    await vi.waitFor(() => expect(writeText).toHaveBeenCalledWith(snippet));
    fireEvent.click(within(box).getByRole('button', { name: 'Copy Markdown' }));
    await vi.waitFor(() =>
      expect(writeText).toHaveBeenLastCalledWith(
        `[![Shipbadge agent-ready badge](${SITE_URL}/badge/${TOKEN}.svg)](${SITE_URL}/badge/${TOKEN})`,
      ),
    );
  });

  it('explains the home-page rule and the skipped-for-time case', () => {
    const { rerender } = render(
      <AiReadinessCard ai={ai({ score: 92 })} securityScore={97} blockers={['not_home']} />,
    );
    expect(screen.getByTestId('ai-badge-note')).toHaveTextContent(
      /Badges are issued for a site's home page over HTTPS/,
    );
    rerender(<AiReadinessCard ai={ai({ score: 92 })} securityScore={97} blockers={['skipped']} />);
    expect(screen.getByTestId('ai-badge-note')).toHaveTextContent(/skipped/);
    rerender(<AiReadinessCard ai={ai({ score: 92 })} securityScore={97} blockers={['severity']} />);
    expect(screen.getByTestId('ai-badge-note')).toHaveTextContent(/critical and high findings/);
  });

  it('at 80/80 but with no token (badges off): no badge section and no note', () => {
    render(<AiReadinessCard ai={ai({ score: 92 })} securityScore={97} badge={null} />);
    expect(screen.queryByTestId('ai-badge')).toBeNull();
    expect(screen.queryByTestId('ai-badge-note')).toBeNull();
  });
});

describe('report view and fix prompt', () => {
  it('the demo report shows the AI card; a report without aiReadiness does not', async () => {
    const report = buildMockScanReport('https://example.com/');
    const { rerender } = render(<ReportView report={report} mock />);
    expect(await screen.findByTestId('ai-readiness-card')).toBeInTheDocument();
    rerender(<ReportView report={{ ...report, aiReadiness: undefined }} mock />);
    expect(screen.queryByTestId('ai-readiness-card')).toBeNull();
  });

  it('passes the scanned host to the badge: the preview name and the snippet width carry it', async () => {
    const base = buildMockScanReport('https://shop.example.com/');
    const report = {
      ...base,
      findings: [],
      summary: { ...base.summary, score: 97, critical: 0, high: 0 },
      aiReadiness: { ...base.aiReadiness!, score: 92 },
    };
    render(
      <ReportView
        report={report}
        mock
        badge={{ token: TOKEN, expiresAt: '2027-01-01T00:00:00.000Z' }}
      />,
    );
    const box = await screen.findByTestId('ai-badge');
    expect(
      within(box).getByRole('img', {
        name: 'Shipbadge · agent-ready · AI 92 · Security 97 · shop.example.com',
      }),
    ).toBeInTheDocument();
    const width = badgeWidth({ ai: 92, security: 97, host: 'shop.example.com' });
    expect(width).not.toBe(badgeWidth({ ai: 92, security: 97 }));
    expect(screen.getByTestId('ai-badge-snippet').textContent).toContain(`width="${width}"`);
    expect(within(box).getByRole('img')).toHaveAttribute('width', String(width));
  });

  it('the fix prompt lists failing and warning AI checks, failures first, and skips pass and n/a', () => {
    const report = buildMockScanReport('https://example.com/');
    report.aiReadiness!.checks[2] = {
      ...report.aiReadiness!.checks[2],
      status: 'fail',
      detail: 'Broken thing.',
    };
    const prompt = buildAiFixPrompt(report);
    expect(prompt).toContain('AI-readiness score: 70/100.');
    expect(prompt).toContain('[HIGH] Content visible without JavaScript');
    expect(prompt).toContain('llms.txt');
    expect(prompt).toContain('AI crawler policy');
    expect(prompt.indexOf('Content visible without JavaScript')).toBeLessThan(
      prompt.indexOf('llms.txt'),
    );
    expect(prompt).not.toContain('[PASS]');
    expect(prompt).not.toContain('API schema exposure');
  });

  it('the fix prompt has no AI section when every check passes, and works with no aiReadiness', () => {
    const report = buildMockScanReport('https://example.com/');
    expect(buildAiFixPrompt({ ...report, aiReadiness: undefined })).not.toContain(
      'AI-readiness score',
    );
    report.aiReadiness!.checks.forEach((c) => (c.status = 'pass'));
    expect(buildAiFixPrompt(report)).not.toContain('(AI-readiness)');
  });

  it('the AI-only issues still reach the prompt when there are no security findings', () => {
    const report = buildMockScanReport('https://example.com/');
    const prompt = buildAiFixPrompt({ ...report, findings: [] });
    expect(prompt).toContain('Items to fix');
    expect(prompt).toContain('llms.txt');
  });
});

describe('runFreeQuickScan badge handling', () => {
  const respond = (body: unknown) =>
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
  const report = buildMockScanReport('https://example.com/');

  it('returns a well-formed badge and drops a malformed one', async () => {
    respond({
      success: true,
      report,
      badge: { token: TOKEN, expiresAt: '2027-01-01T00:00:00.000Z' },
    });
    const ok = await runFreeQuickScan('example.com');
    expect(ok.ok && ok.badge).toEqual({ token: TOKEN, expiresAt: '2027-01-01T00:00:00.000Z' });
    respond({ success: true, report, badge: { token: '<script>', expiresAt: '' } });
    const bad = await runFreeQuickScan('example.com');
    expect(bad.ok && bad.badge).toBeUndefined();
  });
});
