// @vitest-environment jsdom
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SiteNav } from '@/components/SiteNav';
import { focusScanInput, ScanBar, SCAN_INPUT_ID } from '@/components/ScanBar';

const router = vi.hoisted(() => ({ push: vi.fn() }));

vi.mock('next/navigation', () => ({
  useRouter: () => router,
  usePathname: () => '/',
  useSearchParams: () => new URLSearchParams(),
}));

describe('SiteNav', () => {
  beforeEach(() => router.push.mockReset());

  it('sends "Scan free" to /scan when the page has no scan box', () => {
    render(<SiteNav />);

    fireEvent.click(screen.getByRole('button', { name: 'Scan free' }));

    expect(router.push).toHaveBeenCalledWith('/scan');
  });

  it('focuses the scan box instead of navigating when the page has one', () => {
    render(
      <>
        <SiteNav />
        <ScanBar value="" onChange={vi.fn()} onSubmit={vi.fn()} buttonLabel="Go" />
      </>,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Scan free' }));

    expect(router.push).not.toHaveBeenCalled();
  });

  it('links the brand to the home page', () => {
    render(<SiteNav />);
    expect(screen.getByRole('link', { name: 'Shipbadge home' })).toHaveAttribute('href', '/');
  });

  it('has the section links and "Scan free" in the header, with no marketplace toggle or pricing', () => {
    render(<SiteNav />);

    const header = screen.getByRole('banner');
    expect(within(header).queryByRole('button', { name: /More/ })).not.toBeInTheDocument();
    expect(within(header).queryByRole('radio', { hidden: true })).not.toBeInTheDocument();
    // The desktop nav is display:none below the lg breakpoint, so look it up without role queries.
    const main = header.querySelector<HTMLElement>('nav[aria-label="Main"]')!;
    for (const label of [
      'How it works',
      'Agent exposure',
      'For agents',
      'Quantum-safe',
      'FAQ',
      'Docs',
      'About',
    ]) {
      expect(within(main).getByRole('link', { name: label, hidden: true })).toBeInTheDocument();
    }
    expect(within(main).queryByRole('link', { name: 'Pricing', hidden: true })).toBeNull();
    expect(within(header).getByRole('button', { name: 'Scan free' })).toBeInTheDocument();
    expect(header.textContent).not.toMatch(/\$\d|coming soon|token sale|airdrop/i);
  });

  it('keeps the mobile menu to the site links', async () => {
    render(<SiteNav />);

    fireEvent.click(screen.getByRole('button', { name: 'Open menu' }));
    const menu = await screen.findByRole('navigation', { name: 'Site menu' });
    expect(within(menu).queryByRole('radio')).not.toBeInTheDocument();
    expect(
      within(menu)
        .getAllByRole('link')
        .map((a) => a.textContent),
    ).toEqual([
      'How it works',
      'Agent exposure',
      'For agents',
      'Quantum-safe',
      'FAQ',
      'Scanner',
      'Docs',
      'About',
    ]);
  });
});

describe('ScanBar', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.mocked(window.matchMedia).mockImplementation(
      (query: string) =>
        ({
          matches: false,
          media: query,
          addEventListener: vi.fn(),
          removeEventListener: vi.fn(),
        }) as unknown as MediaQueryList,
    );
  });

  it('labels the input and ignores submits while busy', () => {
    const onSubmit = vi.fn();
    render(
      <ScanBar
        value="https://a.example"
        onChange={vi.fn()}
        onSubmit={onSubmit}
        buttonLabel="Go"
        busy
      />,
    );

    const input = screen.getByLabelText('Website URL to scan');
    expect(input).toHaveAttribute('id', SCAN_INPUT_ID);
    expect(input).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Scanning…' })).toBeDisabled();

    fireEvent.submit(input.closest('form')!);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it('focuses immediately without smooth scrolling when reduced motion is preferred', () => {
    vi.useFakeTimers();
    vi.mocked(window.matchMedia).mockImplementation(
      (query: string) => ({ matches: true, media: query }) as unknown as MediaQueryList,
    );
    render(<ScanBar value="" onChange={vi.fn()} onSubmit={vi.fn()} buttonLabel="Go" />);

    expect(focusScanInput()).toBe(true);
    act(() => vi.advanceTimersByTime(0));

    expect(window.scrollTo).toHaveBeenCalledWith({ top: 0, behavior: 'auto' });
    expect(screen.getByLabelText('Website URL to scan')).toHaveFocus();
  });

  it('reports when there is no scan box to focus', () => {
    expect(focusScanInput()).toBe(false);
  });
});
