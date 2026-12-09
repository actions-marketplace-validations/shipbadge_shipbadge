/**
 * Who earns the badge. Pure (no server-only imports) so the scan route and the result page apply
 * the same rule. A badge is issued only when ALL of these hold:
 *   - AI-ready score and security score are both at least 80;
 *   - the report has no critical or high finding (whatever the scores say);
 *   - the scan was of a site's home page over HTTPS (plain https://host/, no port or path) and did
 *     not end on another host (no cross-host redirect);
 *   - nothing was skipped for time: no slow-site disclaimer and no AI check skipped.
 */

export const BADGE_MIN_SCORE = 80;

export type BadgeBlocker = 'scores' | 'severity' | 'not_home' | 'skipped';

export interface BadgeReportLike {
  meta?: { targetUrl?: string; scannedUrl?: string };
  summary?: { score?: number; critical?: number; high?: number };
  findings?: { severity?: string }[];
  disclaimers?: string[];
  aiReadiness?: { score?: number; checks?: { status?: string; detail?: string }[] };
}

/** The slow-site note the engine adds when probes were skipped for the time limit. */
const SLOW_SITE_RE = /responded slowly/i;

function isPlainHttpsHome(url: string | undefined): URL | null {
  try {
    const u = new URL(url ?? '');
    return u.protocol === 'https:' && u.port === '' && u.pathname === '/' && u.search === ''
      ? u
      : null;
  } catch {
    return null;
  }
}

/** Why this report earns no badge; empty when it does. */
export function badgeBlockers(report: BadgeReportLike): BadgeBlocker[] {
  const out: BadgeBlocker[] = [];
  const security = report.summary?.score;
  const ai = report.aiReadiness?.score;
  if (
    typeof security !== 'number' ||
    typeof ai !== 'number' ||
    security < BADGE_MIN_SCORE ||
    ai < BADGE_MIN_SCORE
  ) {
    out.push('scores');
  }
  const severe =
    (report.findings ?? []).some((f) => f.severity === 'critical' || f.severity === 'high') ||
    (report.summary?.critical ?? 0) + (report.summary?.high ?? 0) > 0;
  if (severe) out.push('severity');

  const target = isPlainHttpsHome(report.meta?.targetUrl);
  let sameHost = false;
  if (target) {
    const scanned = report.meta?.scannedUrl;
    try {
      sameHost = scanned === undefined || new URL(scanned).hostname === target.hostname;
    } catch {
      sameHost = false;
    }
  }
  if (!target || !sameHost) out.push('not_home');

  const skipped =
    (report.disclaimers ?? []).some((d) => SLOW_SITE_RE.test(d)) ||
    (report.aiReadiness?.checks ?? []).some(
      (c) => c.status === 'n/a' && /^Skipped:/.test(c.detail ?? ''),
    );
  if (skipped) out.push('skipped');
  return out;
}
