import 'server-only';
import { cache } from 'react';
import { DbUnavailableError, getScanDb } from './db';
import { isDenylistedHost } from '../scanner/denylist';
import { isScanReport, sanitizeSharedReport, SHARE_ID_RE } from '../ui/sharedReport';
import type { ScanReport } from '../ui/types';

export type SharedReportLookup =
  | { state: 'ok'; report: ScanReport; createdAt: string; expiresAt: string }
  | { state: 'missing' }
  | { state: 'unavailable' };

/**
 * The shared report for an id. An id of the wrong shape never reaches the database, and the report is sanitised for public view. Cached for the
 * duration of one request, so the page and its metadata share one lookup.
 */
export const loadSharedReport = cache(async (id: string): Promise<SharedReportLookup> => {
  if (!SHARE_ID_RE.test(id)) return { state: 'missing' };
  try {
    const row = await getScanDb().shareGet(id);
    if (!row) return { state: 'missing' };
    if (!isScanReport(row.report)) return { state: 'missing' };
    // A site that opted out of scanning is not shown either, even from an older report.
    const host = row.host.replace(/:http$/, '');
    let reportHost = '';
    try {
      reportHost = new URL(row.report.meta.targetUrl).hostname;
    } catch {
      /* no host to check */
    }
    if (isDenylistedHost(host) || (reportHost && isDenylistedHost(reportHost))) {
      return { state: 'missing' };
    }
    return {
      state: 'ok',
      report: sanitizeSharedReport(row.report),
      createdAt: row.createdAt,
      expiresAt: row.expiresAt,
    };
  } catch (error) {
    console.error(
      '[share] could not read a shared report:',
      error instanceof DbUnavailableError ? error.message : 'unknown',
    );
    return { state: 'unavailable' };
  }
});
