// @vitest-environment jsdom
import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CHECK_STEP_MS, SampleResultSection } from '@/components/landing/SampleResult';
import { SAMPLE_RESULT, SCAN_CHECKS, sampleSeverityCounts } from '@/lib/ui/content';

const motion = vi.hoisted(() => ({ reduce: false }));

vi.mock('@/lib/ui/useReducedMotion', () => ({ useReducedMotion: () => motion.reduce }));

const replayButton = () => screen.getByRole('button', { name: /Replay/ });

describe('SampleResultSection', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    motion.reduce = false;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows the finished sample by default', () => {
    render(<SampleResultSection />);

    expect(screen.getByRole('heading', { name: /Grade F · At risk/ })).toBeInTheDocument();
    expect(screen.getByText(SAMPLE_RESULT.findings[0].title)).toBeInTheDocument();
    expect(screen.getByText('Quantum')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\$\d|coming soon/i);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('replays the scan check by check, then shows the result again', () => {
    render(<SampleResultSection />);

    replayButton().focus();
    fireEvent.click(replayButton());
    expect(screen.getByRole('status')).toHaveTextContent('Scanning example-app.dev…');
    expect(replayButton()).toHaveAttribute('aria-disabled', 'true');
    expect(replayButton()).toHaveTextContent('Replaying…');
    // Focus stays on the button while it replays (a disabled button would drop it).
    expect(replayButton()).toHaveFocus();

    act(() => vi.advanceTimersByTime(CHECK_STEP_MS));
    expect(screen.getByText(SCAN_CHECKS[0])).toHaveAttribute('data-done', 'true');
    // A second press while replaying is ignored rather than restarting the replay.
    fireEvent.click(replayButton());
    expect(screen.getByText(SCAN_CHECKS[0])).toHaveAttribute('data-done', 'true');
    expect(screen.getByText(SCAN_CHECKS[1])).toHaveAttribute('data-done', 'false');

    for (let i = 1; i < SCAN_CHECKS.length; i++) {
      act(() => vi.advanceTimersByTime(CHECK_STEP_MS));
    }
    expect(screen.getByText(SCAN_CHECKS[SCAN_CHECKS.length - 1])).toHaveAttribute(
      'data-done',
      'true',
    );

    act(() => vi.advanceTimersByTime(300));
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    expect(screen.getByText(SAMPLE_RESULT.findings[0].title)).toBeInTheDocument();
    expect(replayButton()).toHaveAttribute('aria-disabled', 'false');
    expect(replayButton()).toHaveFocus();
  });

  it('skips the animated replay when reduced motion is preferred', () => {
    motion.reduce = true;
    render(<SampleResultSection />);

    fireEvent.click(replayButton());

    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    expect(replayButton()).toHaveTextContent('Replay sample scan');
  });

  it('derives severity counts from the sample findings, leaving the quantum item out', () => {
    expect(sampleSeverityCounts()).toEqual({ critical: 1, high: 1, medium: 3, low: 1 });
  });
});
