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

describe('TeamInterest', () => {
  it('asks honestly: free today, nothing for sale, one button', () => {
    render(<TeamInterest />);
    const text = document.body.textContent ?? '';
    expect(text).toContain('Shipbadge is free.');
    expect(text).toContain('It is not available and nothing is for sale.');
    expect(screen.getAllByRole('button')).toHaveLength(1);
    expect(screen.getByRole('button', { name: "Yes, I'd use it" })).toBeInTheDocument();
  });

  it('posts {"choice":"team"} to /api/interest, then thanks and remembers it', async () => {
    render(<TeamInterest />);
    fireEvent.click(screen.getByRole('button', { name: "Yes, I'd use it" }));
    expect(await screen.findByText('Thanks, counted. No email, no tracking.')).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/interest',
      expect.objectContaining({ method: 'POST', body: '{"choice":"team"}' }),
    );
    expect(window.localStorage.getItem(INTEREST_STORAGE_KEY)).toBe('1');
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('shows the thanks state on return without posting again', async () => {
    window.localStorage.setItem(INTEREST_STORAGE_KEY, '1');
    render(<TeamInterest />);
    expect(await screen.findByText('Thanks, counted. No email, no tracking.')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('a failed request is not remembered and the button stays', async () => {
    fetchMock.mockResolvedValue(new Response('{}', { status: 503 }));
    render(<TeamInterest />);
    fireEvent.click(screen.getByRole('button', { name: "Yes, I'd use it" }));
    await waitFor(() => expect(screen.getByText(/could not be counted/)).toBeInTheDocument());
    expect(window.localStorage.getItem(INTEREST_STORAGE_KEY)).toBeNull();
    expect(screen.getByRole('button', { name: "Yes, I'd use it" })).toBeEnabled();
  });
});
