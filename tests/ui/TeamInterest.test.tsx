// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { INTEREST_STORAGE_KEY, TeamInterest } from '@/components/landing/TeamInterest';

const fetchMock = vi.fn();
beforeEach(() => {
  window.localStorage.clear();
  fetchMock.mockReset().mockResolvedValue(new Response(null, { status: 204 }));
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

const THANKS = 'Thanks! No email, no tracking.';

describe('TeamInterest', () => {
  it('asks honestly: free today, nothing for sale, a yes and a no', () => {
    render(<TeamInterest />);
    const text = document.body.textContent ?? '';
    expect(text).toContain('Shipbadge is free.');
    expect(text).toContain('It is not available and nothing is for sale.');
    expect(screen.getAllByRole('button').map((b) => b.textContent)).toEqual([
      "Yes, I'd use it",
      'Not for us',
    ]);
  });

  it('has an always-present live region, empty until there is something to say', () => {
    render(<TeamInterest />);
    const live = screen.getByRole('status');
    expect(live).toHaveAttribute('aria-live', 'polite');
    expect(live).toBeEmptyDOMElement();
  });

  it.each([
    ["Yes, I'd use it", 'team'],
    ['Not for us', 'no'],
  ])(
    '%s posts {"choice":"%s"}, says thanks (not "counted"), remembers it and moves focus',
    async (label, choice) => {
      render(<TeamInterest />);
      fireEvent.click(screen.getByRole('button', { name: label }));
      const live = await screen.findByText(THANKS);
      expect(live).toBe(screen.getByRole('status'));
      expect(document.body.textContent).not.toMatch(/counted/);
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/interest',
        expect.objectContaining({ method: 'POST', body: JSON.stringify({ choice }) }),
      );
      expect(window.localStorage.getItem(INTEREST_STORAGE_KEY)).toBe(choice);
      expect(screen.queryByRole('button')).not.toBeInTheDocument();
      await waitFor(() => expect(live).toHaveFocus());
    },
  );

  it('shows the thanks state on return without posting again', async () => {
    window.localStorage.setItem(INTEREST_STORAGE_KEY, 'team');
    render(<TeamInterest />);
    expect(await screen.findByText(THANKS)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByRole('status')).not.toHaveFocus();
  });

  it('a failed request is not remembered and the buttons stay', async () => {
    fetchMock.mockResolvedValue(new Response('{}', { status: 503 }));
    render(<TeamInterest />);
    fireEvent.click(screen.getByRole('button', { name: "Yes, I'd use it" }));
    await waitFor(() => expect(screen.getByText(/could not be sent/)).toBeInTheDocument());
    expect(window.localStorage.getItem(INTEREST_STORAGE_KEY)).toBeNull();
    expect(screen.getByRole('button', { name: "Yes, I'd use it" })).toBeEnabled();
  });
});
