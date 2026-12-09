/**
 * Human-readable rate-limit wait, e.g. 16023 → "about 4h 27m", 120 → "about 2m",
 * 3600 → "about 1h". Under a minute stays in seconds ("about 45s").
 */
export function formatRetryAfter(totalSeconds: number): string {
  const seconds = Math.max(0, Math.round(totalSeconds));
  if (seconds < 60) return `about ${seconds}s`;

  const totalMinutes = Math.round(seconds / 60);
  const hours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (hours === 0) return `about ${minutes}m`;
  return minutes === 0 ? `about ${hours}h` : `about ${hours}h ${minutes}m`;
}
