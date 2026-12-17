import { isScanReport } from './sharedReport';
import type { BadgeInfo, ScanApiResponse, ScanHandoff, ScanReport, ScanUiError } from './types';

/** Same-origin scan endpoint. */
export const SCAN_ENDPOINT = '/api/scan';

/** Same-origin endpoint that turns a scan result into a public link (only when the user asks). */
export const SHARE_ENDPOINT = '/api/share';

/** sessionStorage key of the one-shot landing-page handoff. */
export const SCAN_HANDOFF_KEY = 'shipbadge:scan-handoff';

/** Shown for input that is not a website address (client-side check, INVALID_URL, other 400s). */
export const INVALID_URL_MESSAGE =
  'Enter a website address like example.com or https://example.com';

/** Friendly copy for scanner API errors. Unknown codes fall back to the server message. */
export const SCAN_ERROR_MESSAGES = {
  invalidUrl: INVALID_URL_MESSAGE,
  dnsNotFound: "We couldn't find that domain. Check the spelling and try again.",
  timeout: 'The site took too long to respond. Try the scan again in a moment.',
  ssrfBlocked: "This address can't be scanned.",
  rateLimit: 'Free scan limit reached. Try again tomorrow.',
  rateLimitBurst: 'Too many requests. Wait a few seconds and try again.',
  targetLimit: "This site has reached today's scan limit.",
  busy: 'The scanner is busy right now. Please try again in a little while.',
  busyDaily: "Today's live scan capacity for everyone has been used.",
  tooLarge: 'That request was too large. Enter just the website address.',
  denylisted: 'This site has asked not to be scanned, so Shipbadge will not scan it.',
  network: 'Could not reach the scanner. Check your connection or try again later.',
  backendUnavailable:
    'The scanner is temporarily unavailable. Try again in a few minutes, or view a sample report.',
} as const;

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

/** A public-looking host: a dotted name (example.com), an IPv4 address or a bracketed IPv6. */
function isScannableHost(hostname: string): boolean {
  if (hostname.startsWith('[') || IPV4_RE.test(hostname)) return true;
  const labels = hostname.replace(/\.$/, '').split('.');
  return labels.length >= 2 && labels.every(Boolean) && /[a-z]/i.test(labels[labels.length - 1]);
}

/**
 * Trim, accept bare hosts (prepends https://) and any-case http(s) schemes, and return the
 * normalised URL the API expects. Returns null for anything that is not a website address, so
 * obviously bad input never reaches the API.
 */
export function normalizeScanUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  // Reject other explicit schemes (ftp://, file://) instead of turning them into https://ftp//…
  if (hasScheme && !/^https?:\/\//i.test(trimmed)) return null;
  try {
    const url = new URL(hasScheme ? trimmed : `https://${trimmed}`);
    return isScannableHost(url.hostname) ? url.toString() : null;
  } catch {
    return null;
  }
}

function parseRetryAfter(header: string | null): number | undefined {
  if (!header) return undefined;
  const secs = Number(header);
  if (Number.isFinite(secs)) return Math.max(0, Math.ceil(secs));
  const date = Date.parse(header);
  if (Number.isFinite(date)) {
    return Math.max(0, Math.ceil((date - Date.now()) / 1000));
  }
  return undefined;
}

type ScanErrorBody =
  ScanApiResponse | { error?: string; message?: string; code?: string; reason?: string };

/** Reserve null for non-JSON responses (notably the firewall's HTML 403). */
async function readEnvelope(res: Response): Promise<Record<string, unknown> | null> {
  try {
    const value = await res.json();
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return null;
  }
}

/**
 * Map a scanner API error to UI copy. Known codes get friendly text first; a code this client does
 * not know keeps the server's own message; then the HTTP status decides. `jsonBody` is false when
 * the response was not JSON at all (the managed firewall answers some requests with an HTML page).
 */
export function mapHttpErrorToUi(
  status: number,
  body: ScanErrorBody,
  retryAfterHeader: string | null,
  jsonBody = true,
): ScanUiError {
  const serverMsg =
    ('error' in body && typeof body.error === 'string' && body.error) ||
    ('message' in body && typeof body.message === 'string' && body.message);
  const code = 'code' in body && typeof body.code === 'string' ? body.code.toUpperCase() : '';
  const retryAfterSeconds = parseRetryAfter(retryAfterHeader);

  // The managed firewall in front of the app blocks request bodies that look like an attack (for
  // example a URL with an IP address or a cloud metadata host) with an HTML 403 page.
  if (status === 403 && !jsonBody) {
    return { kind: 'ssrf_blocked', message: SCAN_ERROR_MESSAGES.ssrfBlocked };
  }
  if (code === 'RATE_LIMITED_BURST') {
    return {
      kind: 'rate_limit_burst',
      message: SCAN_ERROR_MESSAGES.rateLimitBurst,
      retryAfterSeconds,
    };
  }
  if (code === 'TARGET_LIMIT') {
    return { kind: 'target_limit', message: SCAN_ERROR_MESSAGES.targetLimit, retryAfterSeconds };
  }
  if (code === 'RATE_LIMITED' || status === 429) {
    return { kind: 'rate_limit', message: SCAN_ERROR_MESSAGES.rateLimit, retryAfterSeconds };
  }
  if (code === 'SCANNER_BUSY') {
    const daily = 'reason' in body && body.reason === 'daily_capacity';
    return {
      kind: 'busy',
      message: daily ? SCAN_ERROR_MESSAGES.busyDaily : SCAN_ERROR_MESSAGES.busy,
      retryAfterSeconds,
      busyReason: daily ? 'daily_capacity' : 'busy',
    };
  }
  if (code === 'PAYLOAD_TOO_LARGE' || status === 413) {
    return { kind: 'too_large', message: SCAN_ERROR_MESSAGES.tooLarge };
  }
  if (code === 'TARGET_DENYLISTED') {
    return { kind: 'denylisted', message: SCAN_ERROR_MESSAGES.denylisted };
  }
  if (code === 'DNS_NOT_FOUND') {
    return { kind: 'dns_not_found', message: SCAN_ERROR_MESSAGES.dnsNotFound };
  }
  if (code === 'SSRF_BLOCKED') {
    return { kind: 'ssrf_blocked', message: SCAN_ERROR_MESSAGES.ssrfBlocked };
  }
  if (code === 'TARGET_TIMEOUT' || (status === 504 && !code)) {
    return { kind: 'timeout', message: SCAN_ERROR_MESSAGES.timeout };
  }
  if (code === 'INVALID_URL' || (status === 400 && !code)) {
    return { kind: 'invalid_url', message: SCAN_ERROR_MESSAGES.invalidUrl };
  }
  if (status === 404 || status === 501 || status === 502 || status === 503) {
    return {
      kind: 'backend_unavailable',
      message: SCAN_ERROR_MESSAGES.backendUnavailable,
      retryAfterSeconds,
    };
  }
  if (status === 400) {
    // A code this client does not know yet: the server's sentence is the best copy.
    return { kind: 'invalid_url', message: serverMsg || SCAN_ERROR_MESSAGES.invalidUrl };
  }
  return { kind: 'unknown', message: serverMsg || `Request failed (${status})` };
}

export type ScanRunResult =
  | {
      ok: true;
      report: ScanReport;
      cached: boolean;
      cachedAt?: string;
      /** The site reached its daily scan cap: this is its latest stored report, possibly hours old. */
      stale?: boolean;
      badge?: BadgeInfo;
      shareToken?: string;
    }
  | { ok: false; error: ScanUiError };

/** The badge from the API, only when it has the shape the result page needs. */
function validBadge(value: unknown): BadgeInfo | undefined {
  const b = value as Partial<BadgeInfo> | null | undefined;
  return b && typeof b.token === 'string' && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(b.token)
    ? { token: b.token, expiresAt: typeof b.expiresAt === 'string' ? b.expiresAt : '' }
    : undefined;
}

/** Run one free quick scan through the same-origin API. Never throws. */
export async function runFreeQuickScan(url: string): Promise<ScanRunResult> {
  const normalized = normalizeScanUrl(url);
  if (!normalized) {
    return { ok: false, error: { kind: 'invalid_url', message: INVALID_URL_MESSAGE } };
  }

  let res: Response;
  try {
    res = await fetch(SCAN_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ url: normalized }),
    });
  } catch {
    return { ok: false, error: { kind: 'network', message: SCAN_ERROR_MESSAGES.network } };
  }

  const body = await readEnvelope(res);
  if (res.ok && body?.success === true && isScanReport(body.report)) {
    return {
      ok: true,
      report: body.report,
      cached: body.cached === true,
      cachedAt: typeof body.cachedAt === 'string' ? body.cachedAt : undefined,
      stale: body.stale === true ? true : undefined,
      badge: validBadge(body.badge),
      shareToken:
        typeof body.shareToken === 'string' &&
        /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(body.shareToken)
          ? body.shareToken
          : undefined,
    };
  }

  return {
    ok: false,
    error: res.ok
      ? { kind: 'unknown', message: 'The scanner returned an invalid report. Please try again.' }
      : mapHttpErrorToUi(res.status, body ?? {}, res.headers.get('retry-after'), body !== null),
  };
}

export type ShareRunResult =
  { ok: true; path: string; expiresAt: string } | { ok: false; message: string };

const SHARE_ERROR_MESSAGES: Record<string, string> = {
  SHARE_EXPIRED: 'This result is too old to share. Scan the site again to get a new one.',
  SHARE_REPLACED:
    'This result was replaced by a newer scan, please rescan the site and share the new result.',
  INVALID_SHARE:
    'This result can no longer be shared (it is out of date). Scan the site again to share it.',
  SHARE_LIMIT: 'Share link limit reached. Try again tomorrow.',
  RATE_LIMITED_BURST: 'Too many requests. Wait a few seconds and try again.',
  SHARING_OFF: 'Sharing is not available right now.',
  SHARE_BUSY: 'Sharing is temporarily unavailable. Try again in a moment.',
};

/** Create the public link for a scan result. Only called when the user clicks "Create share link". Never throws. */
export async function createShareLink(shareToken: string): Promise<ShareRunResult> {
  let res: Response;
  try {
    res = await fetch(SHARE_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ shareToken }),
    });
  } catch {
    return { ok: false, message: SCAN_ERROR_MESSAGES.network };
  }
  const body = (await readEnvelope(res)) ?? {};
  if (
    res.ok &&
    body.success === true &&
    typeof body.path === 'string' &&
    /^\/r\/[A-Za-z0-9_-]{22}$/.test(body.path)
  ) {
    return {
      ok: true,
      path: body.path,
      expiresAt: typeof body.expiresAt === 'string' ? body.expiresAt : '',
    };
  }
  const code = typeof body.code === 'string' ? body.code : '';
  return {
    ok: false,
    message: SHARE_ERROR_MESSAGES[code] ?? 'Could not create the link. Please try again.',
  };
}

/**
 * "less than a minute ago", "7 minutes ago", then hours ("3 hours ago") from 60 minutes and days
 * ("1 day ago") from 24 hours. Null when the time is unusable.
 */
export function formatCachedAgo(cachedAt: string | undefined, now: number): string | null {
  if (!cachedAt) return null;
  const then = Date.parse(cachedAt);
  if (!Number.isFinite(then)) return null;
  const minutes = Math.floor(Math.max(0, now - then) / 60_000);
  if (minutes < 1) return 'less than a minute ago';
  if (minutes < 60) return minutes === 1 ? '1 minute ago' : `${minutes} minutes ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return hours === 1 ? '1 hour ago' : `${hours} hours ago`;
  const days = Math.floor(hours / 24);
  return days === 1 ? '1 day ago' : `${days} days ago`;
}

/** "Dec 10, 2026, 3:04 PM" in the visitor's time zone; null when the time is unusable. */
export function formatCompletedAt(iso: string | undefined): string | null {
  if (!iso) return null;
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return null;
  return t.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/** Store the landing-page URL for /scan to pick up once. Safe to call without sessionStorage. */
export function stashScanHandoff(scanUrl: string): void {
  try {
    const value: ScanHandoff = { scanUrl };
    window.sessionStorage.setItem(SCAN_HANDOFF_KEY, JSON.stringify(value));
  } catch {
    // Storage blocked: the scan page simply opens empty.
  }
}

/** Read and remove the handoff. Returns a normalised URL or null. */
export function takeScanHandoff(): string | null {
  try {
    const raw = window.sessionStorage.getItem(SCAN_HANDOFF_KEY);
    if (raw === null) return null;
    window.sessionStorage.removeItem(SCAN_HANDOFF_KEY);
    const url = (JSON.parse(raw) as Partial<ScanHandoff> | null)?.scanUrl;
    return typeof url === 'string' ? normalizeScanUrl(url) : null;
  } catch {
    return null;
  }
}
