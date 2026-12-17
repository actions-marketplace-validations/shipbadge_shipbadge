import { describe, expect, it } from 'vitest';
import { formatUtcDate } from '@/lib/formatDate';

describe('formatUtcDate', () => {
  it('shows the UTC calendar day whatever the local time zone is', () => {
    expect(formatUtcDate('2027-01-15T00:30:00.000Z')).toBe('January 15, 2027');
    expect(formatUtcDate('2027-01-15T23:59:00.000Z')).toBe('January 15, 2027');
  });
});
