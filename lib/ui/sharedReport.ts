import { stripUrlQuery, stripUrlQueriesInText } from '@/lib/scanner/stripUrl';
import type { ScanReport } from '@/lib/ui/types';

/** The id of a shared report: 16 random bytes, base64url. */
export const SHARE_ID_RE = /^[A-Za-z0-9_-]{22}$/;

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * True when a stored report has the fields the report view reads. A shared report comes from the
 * server's own cache, so this is a guard against a bad row, not against a hostile client.
 */
export function isScanReport(value: unknown): value is ScanReport {
  if (!isObj(value) || !isObj(value.meta) || !isObj(value.summary)) return false;
  const { meta, summary } = value;
  if (typeof meta.targetUrl !== 'string' || typeof meta.completedAt !== 'string') return false;
  if (typeof meta.mode !== 'string' || typeof meta.pagesFetched !== 'number') return false;
  if (typeof meta.durationMs !== 'number') return false;
  if (typeof summary.score !== 'number') return false;
  for (const k of ['critical', 'high', 'medium', 'low', 'info']) {
    if (typeof summary[k] !== 'number') return false;
  }
  if (!Array.isArray(value.findings) || !Array.isArray(value.disclaimers)) return false;
  return value.findings.every(
    (f) =>
      isObj(f) &&
      typeof f.id === 'string' &&
      typeof f.severity === 'string' &&
      typeof f.category === 'string' &&
      typeof f.title === 'string' &&
      typeof f.description === 'string' &&
      typeof f.evidence === 'string' &&
      typeof f.remediation === 'string',
  );
}

/** What a shared report shows for a secret finding: no location and no preview of the value. */
export const SECRET_HIDDEN_EVIDENCE =
  'Secret detected in a client-side bundle. Location hidden in shared reports.';

/**
 * What a public page may show about someone else's site, applied again when a shared report is
 * rendered (the database already did it when the share was created): secret findings lose their
 * location and preview, and no query string or fragment survives on the scanned URL or in finding
 * text, because they can carry tokens.
 */
export function sanitizeSharedReport(report: ScanReport): ScanReport {
  const meta = { ...report.meta };
  if (meta.scannedUrl) meta.scannedUrl = stripUrlQuery(meta.scannedUrl);
  meta.targetUrl = stripUrlQuery(meta.targetUrl);
  const findings = report.findings.map((f) => {
    if (f.category === 'secret') {
      const { location: _location, ...rest } = f;
      void _location;
      return { ...rest, evidence: SECRET_HIDDEN_EVIDENCE };
    }
    return {
      ...f,
      evidence: stripUrlQueriesInText(f.evidence),
      description: stripUrlQueriesInText(f.description),
      ...(f.location ? { location: stripUrlQueriesInText(f.location) } : {}),
    };
  });
  return { ...report, meta, findings };
}
