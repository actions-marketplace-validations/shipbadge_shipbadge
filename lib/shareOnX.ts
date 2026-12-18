import { X_HANDLE } from '@/lib/site';

/** X's compose page. Kept in lib (not components) so the page code carries no third-party URL. */
const X_INTENT_URL = 'https://x.com/intent/post';

const validScore = (n: unknown): n is number => typeof n === 'number' && Number.isFinite(n);
const shown = (n: number) => Math.min(100, Math.max(0, Math.round(n)));

/**
 * The post text: scores only, never the scanned site (the person decides what to add). The
 * AI-readiness part is left out entirely when that score is missing or not a number.
 */
export function shareOnXText(scores: { security: unknown; ai?: unknown }): string {
  if (!validScore(scores.security)) return `I scanned my site on ${X_HANDLE}`;
  const security = `${shown(scores.security)}/100 for security`;
  const ai = validScore(scores.ai) ? ` and ${shown(scores.ai)}/100 for AI-readiness` : '';
  return `My site scored ${security}${ai} on ${X_HANDLE}`;
}

/** The compose link for a shared report: URLSearchParams-encoded text and the /r/<id> URL. */
export function shareOnXUrl(opts: { security: unknown; ai?: unknown; shareUrl: string }): string {
  const params = new URLSearchParams({
    text: shareOnXText(opts),
    url: opts.shareUrl,
  });
  return `${X_INTENT_URL}?${params.toString()}`;
}
