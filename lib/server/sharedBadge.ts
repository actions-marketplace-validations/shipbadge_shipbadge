import 'server-only';
import { badgeBlockers } from '../badge/eligibility';
import { BADGE_TTL_SEC, mintBadgeToken } from './badge';
import type { BadgeInfo, ScanReport } from '../ui/types';

/**
 * The badge a shared report earned, if it is still valid. A shared page never mints a fresh
 * badge: the token is made for the scan time, so it runs out 30 days after the scan and not 30
 * days after someone opens the link. Null when the report earned none or it has expired. Never throws.
 */
export function sharedBadgeFor(report: ScanReport, nowMs: number = Date.now()): BadgeInfo | null {
  try {
    if (badgeBlockers(report).length > 0) return null;
    const scannedAt = Date.parse(report.meta.completedAt);
    if (!Number.isFinite(scannedAt)) return null;
    if (scannedAt + BADGE_TTL_SEC * 1000 <= nowMs) return null;
    return (
      mintBadgeToken(
        new URL(report.meta.targetUrl).hostname,
        report.summary.score,
        report.aiReadiness!.score,
        scannedAt,
      ) ?? null
    );
  } catch {
    return null;
  }
}
