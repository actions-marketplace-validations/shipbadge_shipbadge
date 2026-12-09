import 'server-only';
import { Agent } from 'undici';
import { SCANNER_USER_AGENT } from './identity';
import { assertPublicHttpUrl, resolvePublicAddresses, SsrfBlockedError } from './ssrf';

export interface SafeFetchResult {
  url: string;
  status: number;
  headers: Headers;
  bodyText: string;
  contentType: string | null;
}

export interface SafeFetchOptions {
  /** Time limit for the whole request (all redirect hops, headers and body). */
  timeoutMs: number;
  maxBytes: number;
  maxRedirects: number;
  userAgent: string;
  respectRobots?: boolean;
  /** External cancellation (e.g. the scan already has its answer). */
  signal?: AbortSignal;
  /**
   * Called when a hop's response headers arrive: `final` is false for a redirect that will be
   * followed, true for the response whose body is read next. Lets a caller tell a hung connect
   * apart from a slow body download.
   */
  onResponse?: (final: boolean) => void;
}

type ResolvedAddress = { address: string; family: number };

/**
 * An undici Agent whose DNS lookup only ever answers with the addresses we already validated.
 * The request therefore cannot resolve the hostname a second time and land on a private address
 * (DNS rebinding). TLS still verifies the certificate against the original hostname.
 */
export function pinnedLookup(addresses: ResolvedAddress[]) {
  return (_hostname: string, options: unknown, callback: unknown): void => {
    const wantsAll =
      typeof options === 'object' && options !== null && 'all' in options && Boolean(options.all);
    if (wantsAll) {
      (callback as (e: Error | null, a: ResolvedAddress[]) => void)(null, addresses);
    } else {
      const first = addresses[0];
      (callback as (e: Error | null, a: string, f: number) => void)(
        null,
        first.address,
        first.family,
      );
    }
  };
}

export function createPinnedAgent(addresses: ResolvedAddress[]): Agent {
  return new Agent({ connect: { lookup: pinnedLookup(addresses) as never } });
}

/** Abort reason used for our own time limits, so callers classify it as a timeout. */
function timeoutError(message: string): Error {
  return Object.assign(new Error(message), { name: 'TimeoutError' });
}

export async function safeFetch(
  rawUrl: string,
  options: SafeFetchOptions,
): Promise<SafeFetchResult> {
  const deadline = Date.now() + options.timeoutMs;
  let current = assertPublicHttpUrl(rawUrl);
  let addresses = await resolvePublicAddresses(current.hostname);
  let redirects = 0;

  while (true) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw timeoutError(`Request timed out after ${options.timeoutMs}ms`);
    if (options.signal?.aborted) throw options.signal.reason ?? timeoutError('Request cancelled');

    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(timeoutError(`Request timed out after ${options.timeoutMs}ms`)),
      remaining,
    );
    const onExternalAbort = () =>
      controller.abort(options.signal?.reason ?? timeoutError('Request cancelled'));
    options.signal?.addEventListener('abort', onExternalAbort, { once: true });

    const agent = createPinnedAgent(addresses);
    try {
      const res = await fetch(current.toString(), {
        // `dispatcher` is an undici extension to fetch: it pins the validated IP for this hop.
        dispatcher: agent,
        method: 'GET',
        headers: {
          'User-Agent': options.userAgent || SCANNER_USER_AGENT,
          Accept: 'text/html,application/javascript,text/plain,*/*;q=0.8',
        },
        signal: controller.signal,
        redirect: 'manual',
      } as RequestInit & { dispatcher: Agent });
      const isRedirect = res.status >= 300 && res.status < 400;
      options.onResponse?.(!isRedirect);

      if (isRedirect) {
        // Drop the redirect body so the connection is released before the next hop.
        await res.body?.cancel().catch(() => undefined);
        const loc = res.headers.get('location');
        if (!loc || redirects >= options.maxRedirects) {
          throw new SsrfBlockedError('Too many redirects or missing Location header');
        }
        redirects += 1;
        const next = new URL(loc, current);
        current = assertPublicHttpUrl(next.toString());
        addresses = await resolvePublicAddresses(current.hostname);
        continue;
      }

      const buf = await readLimitedBody(res, options.maxBytes);
      const bodyText = buf.toString('utf8', 0, buf.length);

      return {
        url: current.toString(),
        status: res.status,
        headers: res.headers,
        bodyText,
        contentType: res.headers.get('content-type'),
      };
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener('abort', onExternalAbort);
      void agent.close().catch(() => undefined);
    }
  }
}

/**
 * Read at most `maxBytes` of the body. When the cap is hit (or anything goes wrong) the stream is cancelled
 * so the socket is released instead of the rest of a huge response being left to download.
 */
export async function readLimitedBody(res: Response, maxBytes: number): Promise<Buffer> {
  if (!res.body) {
    const t = await res.text();
    return Buffer.from(t.slice(0, maxBytes));
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let finished = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        finished = true;
        break;
      }
      if (!value) continue;
      const remaining = maxBytes - total;
      if (remaining <= 0) break;
      const slice = value.byteLength > remaining ? value.slice(0, remaining) : value;
      chunks.push(slice);
      total += slice.byteLength;
      if (total >= maxBytes) break;
    }
  } finally {
    if (!finished) {
      try {
        await reader.cancel();
      } catch {
        /* the stream may already be errored or closed */
      }
    }
  }

  return Buffer.concat(chunks.map((c) => Buffer.from(c)));
}

export const ROBOTS_MAX_BYTES = 32_000;

/** How long a robots.txt answer is trusted; a warm Lambda must not keep it forever. */
export const ROBOTS_CACHE_TTL_MS = 60 * 60 * 1000;

export interface RobotsRule {
  allow: boolean;
  pattern: string;
}

/** Rules that apply to us, per origin (an empty list = everything allowed). */
const robotsCache = new Map<string, { rules: RobotsRule[]; expiresAt: number }>();

/** Test hook: forget cached robots.txt rules. */
export function clearRobotsCache(): void {
  robotsCache.clear();
}

/**
 * Whether robots.txt lets us scan targetUrl's path. Fails open: an unreachable, slow (past
 * timeoutMs), invalid or missing robots.txt allows the scan. Never rejects. Fetched through
 * safeFetch, so a redirect to a private address is refused like any other. Only definitive
 * answers are cached, so a robots.txt that merely timed out is fetched again next time.
 */
export async function isAllowedByRobots(
  targetUrl: URL,
  userAgent: string,
  timeoutMs: number,
): Promise<boolean> {
  const origin = targetUrl.origin;
  const path = (targetUrl.pathname || '/') + targetUrl.search;
  const isAllowed = (rules: RobotsRule[]) => robotsAllows(rules, path);
  const cached = robotsCache.get(origin);
  if (cached) {
    if (cached.expiresAt > Date.now()) return isAllowed(cached.rules);
    robotsCache.delete(origin);
  }

  try {
    const res = await safeFetch(new URL('/robots.txt', origin).toString(), {
      timeoutMs,
      maxBytes: ROBOTS_MAX_BYTES,
      maxRedirects: 2,
      userAgent,
    });
    const rules =
      res.status >= 200 && res.status < 300 ? parseRobotsRules(res.bodyText, userAgent) : [];
    robotsCache.set(origin, { rules, expiresAt: Date.now() + ROBOTS_CACHE_TTL_MS });
    return isAllowed(rules);
  } catch {
    return true;
  }
}

/** Product token of a User-Agent string: "DeploylensBot/1.0 (+https://...)" -> "deploylensbot". */
function productToken(ua: string): string {
  return (ua.trim().split(/[\s/(]/)[0] || '').toLowerCase();
}

/**
 * Earlier name of this scanner. Sites that opted out under it stay opted out, so groups addressed
 * to it apply as well as groups addressed to the current product token.
 */
const LEGACY_PRODUCT_TOKENS = ['[removed]'];

/**
 * Parse robots.txt per RFC 9309 and return the Allow/Disallow rules that apply to `ua`.
 * - Consecutive User-agent lines form ONE group (they all share the rules that follow).
 * - Groups naming our product token or the legacy [removed] token (case-insensitive) win over the `*` groups; if several groups
 *   name us their rules are combined; `*` is only used when no group names us.
 * - Empty Allow/Disallow values are ignored (an empty Disallow allows everything).
 */
export function parseRobotsRules(robotsTxt: string, ua: string): RobotsRule[] {
  const tokens = new Set([productToken(ua), ...LEGACY_PRODUCT_TOKENS]);
  const groups: { agents: string[]; rules: RobotsRule[] }[] = [];
  let current: { agents: string[]; rules: RobotsRule[] } | null = null;
  let collectingAgents = false;

  for (const rawLine of robotsTxt.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    const directive = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (directive === 'user-agent') {
      if (!current || !collectingAgents) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      collectingAgents = true;
    } else if (directive === 'allow' || directive === 'disallow') {
      collectingAgents = false;
      if (current && value) current.rules.push({ allow: directive === 'allow', pattern: value });
    }
  }

  const named = groups.filter((g) => g.agents.some((a) => tokens.has(a)));
  const chosen = named.length > 0 ? named : groups.filter((g) => g.agents.includes('*'));
  return chosen.flatMap((g) => g.rules);
}

/** `*` matches any run of characters, a trailing `$` anchors the end; otherwise a prefix match. */
function patternToRegExp(pattern: string): RegExp {
  const anchored = pattern.endsWith('$');
  const body = anchored ? pattern.slice(0, -1) : pattern;
  const source = body
    .split('*')
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${source}${anchored ? '$' : ''}`);
}

/** The longest matching rule wins; Allow wins a tie; no matching rule means allowed. */
export function robotsAllows(rules: RobotsRule[], path: string): boolean {
  let best: RobotsRule | null = null;
  for (const rule of rules) {
    if (!patternToRegExp(rule.pattern).test(path)) continue;
    if (
      !best ||
      rule.pattern.length > best.pattern.length ||
      (rule.pattern.length === best.pattern.length && rule.allow && !best.allow)
    ) {
      best = rule;
    }
  }
  return best ? best.allow : true;
}
