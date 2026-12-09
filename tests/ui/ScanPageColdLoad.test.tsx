// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ScanClient from '@/components/ScanClient';
import { runFreeQuickScan } from '@/lib/ui/scanService';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';

vi.mock('next/navigation', () => ({
  useSearchParams: () => new URLSearchParams(''),
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/scan',
}));
vi.mock('@/lib/ui/scanService', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/ui/scanService')>();
  return { ...actual, runFreeQuickScan: vi.fn() };
});
// A slow chunk: the report view only becomes available well after the scan result is in state, the
// way it does on a cold page load. (This file is the only place the report view is delayed.)
vi.mock('@/components/ReportView', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/components/ReportView')>();
  await new Promise((resolve) => setTimeout(resolve, 150));
  return actual;
});

afterEach(() => {
  delete (HTMLElement.prototype as { scrollIntoView?: unknown }).scrollIntoView;
});

describe('ScanClient on a cold load', () => {
  it('scrolls to and focuses the result heading even though the report view loads after the result', async () => {
    const scrollIntoView = vi.fn();
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
      configurable: true,
      value: scrollIntoView,
    });
    vi.mocked(runFreeQuickScan).mockResolvedValue({
      ok: true,
      report: buildMockScanReport('https://my-app.example/'),
      cached: false,
    });
    render(<ScanClient />);
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'https://my-app.example' } });
    fireEvent.click(screen.getByRole('button', { name: /Run free quick scan/i }));

    // The result is in state long before the chunk arrives: nothing to focus yet.
    expect(document.getElementById('dl-report-heading')).toBeNull();

    await waitFor(() => expect(document.getElementById('dl-report-heading')).not.toBeNull(), {
      timeout: 3000,
    });
    await waitFor(() => expect(scrollIntoView).toHaveBeenCalledTimes(1));
    expect(document.activeElement).toBe(document.getElementById('dl-report-heading'));
  });
});
