/** Calendar date in UTC, so every page shows the same expiry day regardless of the viewer's time zone. */
export const formatUtcDate = (iso: string, dateStyle: 'medium' | 'long' = 'long'): string =>
  new Date(iso).toLocaleDateString('en-US', { dateStyle, timeZone: 'UTC' });
