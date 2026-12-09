import 'server-only';

/** Hostname only (no path, query or credentials) so the abuse trail never stores URL secrets. */
export function targetHostname(raw: unknown): string {
  if (typeof raw !== 'string' || !raw.trim()) return 'none';
  const text = raw.trim();
  try {
    return (
      new URL(text.includes('://') ? text : `https://${text}`).hostname.toLowerCase() || 'invalid'
    );
  } catch {
    return 'invalid';
  }
}

export interface ScanTrailEntry {
  mode: 'free' | 'quick' | 'deep';
  host: string;
  status: number;
  code: string;
  durationMs: number;
  cpuMs: number;
}

/** One structured JSON line per scan request. Never the raw IP, the URL path or the query. */
export function logScanRequest(entry: ScanTrailEntry): void {
  console.log(JSON.stringify({ event: 'scan_request', ...entry }));
}
