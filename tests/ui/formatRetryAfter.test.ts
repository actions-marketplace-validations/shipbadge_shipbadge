import { describe, expect, it } from 'vitest';
import { formatRetryAfter } from '@/lib/ui/formatRetryAfter';

describe('formatRetryAfter', () => {
  it.each([
    [16023, 'about 4h 27m'],
    [120, 'about 2m'],
    [3600, 'about 1h'],
    [45, 'about 45s'],
    [1, 'about 1s'],
    [90, 'about 2m'],
    [3599, 'about 1h'],
    [7260, 'about 2h 1m'],
    [86400, 'about 24h'],
  ])('%i seconds → %s', (seconds, expected) => {
    expect(formatRetryAfter(seconds)).toBe(expected);
  });
});
