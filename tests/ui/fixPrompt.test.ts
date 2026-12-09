import { describe, expect, it } from 'vitest';
import { buildAiFixPrompt } from '@/lib/ui/fixPrompt';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';
import type { ScanReport } from '@/lib/ui/types';

const cleanReport = (overrides: Partial<ScanReport> = {}): ScanReport => ({
  meta: {
    scanId: 's-1',
    targetUrl: 'http://example.com/',
    scannedUrl: 'https://example.com/',
    mode: 'quick',
    startedAt: '2026-12-06T00:00:00.000Z',
    completedAt: '2026-12-06T00:00:01.000Z',
    pagesFetched: 4,
    durationMs: 1000,
  },
  summary: { critical: 0, high: 0, medium: 0, low: 0, info: 1, score: 100 },
  findings: [
    {
      id: 'i1',
      severity: 'info',
      category: 'tls',
      title: 'HTTP redirects to HTTPS',
      description: 'Upgrades automatically.',
      evidence: 'http://example.com/ -> https://example.com/',
      remediation: 'Nothing to fix.',
    },
  ],
  disclaimers: [],
  ...overrides,
});

describe('buildAiFixPrompt', () => {
  it('ranks actionable findings by severity and skips pure info notes', () => {
    const prompt = buildAiFixPrompt(buildMockScanReport('https://my-app.vercel.app/'));

    expect(prompt).toContain('https://my-app.vercel.app/');
    expect(prompt).toContain('Exposure score: 42/100 (Grade F, quick scan).');
    expect(prompt).toContain('1. [CRITICAL] Likely API key in client bundle');
    expect(prompt).toContain('Fix: Move secrets to server-side environment variables.');
    expect(prompt).not.toContain('Post-quantum key exchange support not tested');
    expect(prompt).toContain('Instructions: Fix these issues starting with the highest severity');
  });

  it('includes redirect and partial-scan context when present', () => {
    const report = cleanReport({
      meta: {
        ...cleanReport().meta,
        partial: {
          reason: 'cert_expired',
          message: 'Page checks were skipped because the certificate expired.',
        },
      },
      summary: { critical: 1, high: 0, medium: 0, low: 0, info: 0, score: 35 },
      findings: [
        {
          id: 'c1',
          severity: 'critical',
          category: 'tls',
          title: 'TLS certificate has expired',
          description: 'Expired.',
          evidence: 'notAfter 2015-04-12',
          location: 'expired.badssl.com:443',
          remediation: 'Renew now.',
        },
      ],
    });

    const prompt = buildAiFixPrompt(report);
    expect(prompt).toContain('Scanned URL after redirect: https://example.com/');
    expect(prompt).toContain('Note: Page checks were skipped because the certificate expired.');
    expect(prompt).toContain(
      '1. [CRITICAL] TLS certificate has expired (tls · expired.badssl.com:443)',
    );
  });

  it('handles reports with no actionable findings cleanly', () => {
    const prompt = buildAiFixPrompt(cleanReport());
    expect(prompt).toContain('No actionable critical, high, medium, or low findings');
  });
});
