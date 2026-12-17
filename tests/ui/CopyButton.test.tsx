// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CopyButton } from '@/components/CopyButton';

describe('CopyButton', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('keeps its accessible name while "Copied" covers the label', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    render(<CopyButton text="hello" label="Copy JSON" />);

    const button = screen.getByRole('button', { name: 'Copy JSON' });
    fireEvent.click(button);
    await waitFor(() => expect(button.hasAttribute('data-copied')).toBe(true));
    expect(writeText).toHaveBeenCalledWith('hello');
    expect(button.getAttribute('aria-label')).toBe('Copy JSON');
    await waitFor(() => expect(screen.getByRole('status').textContent).toContain('Copied'));
  });
});
