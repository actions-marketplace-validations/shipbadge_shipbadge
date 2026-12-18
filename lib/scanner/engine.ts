import 'server-only';
import { stripUrlQuery } from './stripUrl';
import { randomUUID } from 'node:crypto';
import type { ScanEngineOptions, ScanFinding, ScanReport, TlsProbeFn } from './types';
import {
  safeFetch,
  isAllowedByRobots,
  type SafeFetchOptions,
  type SafeFetchResult,
} from './fetcher';
import { validateScanTarget, SsrfBlockedError } from './ssrf';
import { scanTextForSecrets, type WeakNotes } from './rules/secrets';
import { scanPublicEnvNames } from './rules/publicEnv';
import {
  QUICK_PATH_PROBES,
  SENSITIVE_PATH_PROBES,
  evaluatePathProbe,
  looksLikeHtml,
} from './rules/paths';
import {
  SOURCE_MAP_SEVERITY,
  conventionalMapUrl,
  extractSourceMapUrls,
  isSourceMapUrl,
  looksLikeSourceMap,
} from './sourceMaps';
import { analyzeSecurityHeaders } from './rules/headers';
import { analyzeCookies } from './rules/cookies';
import { analyzeMixedContent } from './rules/mixedContent';
import { analyzeSri } from './rules/sri';
import { extractTags, PAGE_TAG_NAMES } from './rules/htmlTags';
import {
  DNS_LOOKUP_TIMEOUT_MS,
  analyzeDnsHygiene,
  createSystemDnsResolver,
} from './rules/dnsHygiene';
import { SECURITY_TXT_PATH, evaluateSecurityTxt } from './rules/securityTxt';
import { runAiReadiness } from './rules/aiReadiness';
import { recallRobotsText } from './robotsText';
import {
  detectBackendSignals,
  findingsFromBackendSignals,
  probeSupabaseRls,
} from './rules/backends';
import { analyzeTlsProbe, tlsProbeFailure, type TlsCheckResult } from './rules/tls';
import { probeTls } from './tlsProbe';
import {
  classifyCertVerifyError,
  classifyFetchError,
  findingForCertFailure,
  httpErrorForFailure,
  isCertificateFailure,
  ScanFetchError,
  type FetchFailure,
} from './fetchErrors';
import { SCANNER_USER_AGENT } from './identity';
import { countBySeverity, scoreFromFindings } from './scoring';

const SCRIPT_SRC_RE = /<script[^>]{1,2000}?src=["']([^"']{1,2000})["']/gi;

/** Deep mode only: most source maps a scan will fetch beyond the normal page budget. */
export const MAX_JS_LINKED_SOURCE_MAPS = 4;

/**
 * Whole-scan time budget. The scan route allows 60 s per request (`maxDuration`), so a scan must end
 * (report or clean error) well before that.
 */
export const SCAN_DEADLINE_MS = 18_000;
/** robots.txt is a politeness check, not a security control: short budget, fail open. */
export const ROBOTS_TIMEOUT_MS = 3_000;
/** Per TLS handshake attempt; a reset or timed-out handshake is retried while time remains. */
export const TLS_PROBE_TIMEOUT_MS = 6_000;
/**
 * Page fetch: when no attempt has received response headers for this long, start another attempt
 * on a fresh connection WITHOUT cancelling the first (hedging). Some hosts silently drop a share
 * of TCP connects; a hung connect would otherwise wait out undici's 10 s connect timeout.
 */
export const PAGE_HEDGE_MS = 2_500;
/** Do not start another network step with less time than this left in the budget. */
const MIN_STEP_MS = 1_000;
/**
 * Most attempts for the page fetch (hedged or after a reset) and for the TLS handshake (after a
 * reset; a timed-out handshake is only retried once because each one is slow).
 */
const MAX_ATTEMPTS = 3;
const RETRY_BACKOFF_MS = 250;
/**
 * Once the page fetch itself has shown the certificate is broken, the report no longer depends on
 * the TLS handshake; wait at most this long for its details (version, certificate facts).
 */
const CERT_REPORT_TLS_GRACE_MS = 4_000;

const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** `p`, or null if it has not settled within `ms`. */
async function within<T>(p: Promise<T>, ms: number): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<null>((resolve) => (timer = setTimeout(() => resolve(null), ms))),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

const SLOW_SITE_DISCLAIMER =
  'The site responded slowly, so some script, source map or path checks were skipped to finish within the scan time limit.';

interface Budget {
  remaining(): number;
  /** Timeout for the next step: at most `capMs`, never past the deadline. */
  timeout(capMs: number): number;
}

function createBudget(totalMs: number): Budget {
  const endsAt = Date.now() + totalMs;
  const remaining = () => Math.max(0, endsAt - Date.now());
  return { remaining, timeout: (capMs) => Math.min(capMs, remaining()) };
}

type Settled<T> = { ok: true; value: T } | { ok: false; error: unknown };
const settle = <T>(p: Promise<T>): Promise<Settled<T>> =>
  p.then(
    (value) => ({ ok: true as const, value }),
    (error: unknown) => ({ ok: false as const, error }),
  );

/** Report secrets in a probe response without re-reporting an SPA's index.html served for every path. */
function secretsInProbeBody(
  status: number,
  body: string,
  url: string,
  reported: Set<string>,
  weak?: WeakNotes,
): ScanFinding[] {
  if (status < 200 || status >= 300 || looksLikeHtml(body)) return [];
  return scanTextForSecrets(body, url, reported, weak);
}

/** How a failed TLS handshake should be retried: 'reset' (fast), 'timeout' (slow) or not at all. */
function tlsRetryKind(error: unknown): 'reset' | 'timeout' | null {
  if (error instanceof SsrfBlockedError) return null;
  const e = error as { code?: unknown; message?: unknown } | null;
  const message = String(e?.message ?? '');
  if (e?.code === 'ETIMEDOUT' || /timed out/i.test(message)) return 'timeout';
  if (e?.code === 'ECONNRESET' || e?.code === 'EPIPE') return 'reset';
  return /ECONNRESET|EPIPE|socket hang up|closed before the TLS handshake/i.test(message)
    ? 'reset'
    : null;
}

/**
 * Never rejects: probe errors become an info finding so the rest of the scan still reports.
 * Retries a reset handshake (e.g. read ECONNRESET) up to MAX_ATTEMPTS times and a timed-out one
 * once, as long as the budget allows.
 */
async function runTlsCheck(
  target: URL,
  probe: TlsProbeFn,
  capMs: number,
  budget: Budget,
): Promise<TlsCheckResult> {
  let lastError: unknown = new Error('Scan time limit reached before the TLS handshake could run');
  let timeouts = 0;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    const timeoutMs = budget.timeout(capMs);
    if (timeoutMs < MIN_STEP_MS) break;
    try {
      return analyzeTlsProbe(await probe(target, { timeoutMs }), new Date());
    } catch (error) {
      lastError = error;
      const kind = tlsRetryKind(error);
      if (kind === 'timeout') timeouts += 1;
      if (!kind || timeouts > 1) break;
      await pause(Math.min(RETRY_BACKOFF_MS * attempt, budget.remaining()));
    }
  }
  return tlsProbeFailure(target, lastError);
}

/**
 * The page the user asked for, with hedged attempts that share one deadline (`timeoutMs`, capped
 * by the scan budget). Another attempt starts when every running attempt has waited `hedgeMs`
 * for response headers (a hung connect), or right after an attempt is reset; at most MAX_ATTEMPTS.
 * The first response wins and the others are cancelled. A certificate, DNS, refused or blocked
 * failure is final. Once an attempt has its final response headers, no more attempts start while
 * it downloads the body.
 */
function fetchTargetPage(
  url: string,
  base: Omit<SafeFetchOptions, 'timeoutMs' | 'signal' | 'onResponse'>,
  timeoutMs: number,
  hedgeMs: number,
  budget: Budget,
  signal: AbortSignal,
): Promise<SafeFetchResult> {
  const endsAt = Date.now() + budget.timeout(timeoutMs);
  return new Promise<SafeFetchResult>((resolve, reject) => {
    const attempts: Array<{ abort: AbortController; waitingSince: number; done: boolean }> = [];
    let lastError: unknown;
    let settled = false;
    let tick: ReturnType<typeof setTimeout> | undefined;

    const finish = (outcome: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(tick);
      signal.removeEventListener('abort', onAbort);
      for (const a of attempts) if (!a.done) a.abort.abort();
      outcome();
    };
    const onAbort = () => finish(() => reject(signal.reason));
    const canStart = () => attempts.length < MAX_ATTEMPTS && endsAt - Date.now() >= MIN_STEP_MS;

    const start = () => {
      const attempt = { abort: new AbortController(), waitingSince: Date.now(), done: false };
      attempts.push(attempt);
      safeFetch(url, {
        ...base,
        timeoutMs: endsAt - Date.now(),
        signal: attempt.abort.signal,
        onResponse: (final) => {
          attempt.waitingSince = final ? Number.POSITIVE_INFINITY : Date.now();
        },
      }).then(
        (res) => finish(() => resolve(res)),
        (error: unknown) => {
          attempt.done = true;
          if (settled) return;
          lastError = error;
          const kind = error instanceof SsrfBlockedError ? null : classifyFetchError(error).kind;
          // Certificate, DNS, refused, blocked, unknown: another connection would fail the same way.
          if (kind !== 'reset' && kind !== 'timeout') finish(() => reject(error));
          else if (attempts.every((a) => a.done) && !canStart()) finish(() => reject(error));
        },
      );
    };

    // Every RETRY_BACKOFF_MS: start another attempt when all running ones are stuck (or none is left).
    const check = () => {
      const now = Date.now();
      const running = attempts.filter((a) => !a.done);
      if (canStart() && running.every((a) => now - a.waitingSince >= hedgeMs)) start();
      else if (running.length === 0 && !canStart()) return finish(() => reject(lastError));
      tick = setTimeout(check, RETRY_BACKOFF_MS);
    };

    if (signal.aborted) return reject(signal.reason);
    signal.addEventListener('abort', onAbort, { once: true });
    start();
    tick = setTimeout(check, RETRY_BACKOFF_MS);
  });
}

/** Info finding for an http:// target that ended up on https (the https page is what was scored). */
export function httpsRedirectFinding(requested: URL, finalUrl: string): ScanFinding {
  return {
    id: randomUUID(),
    severity: 'info',
    category: 'tls',
    ruleId: 'tls.http_redirects_to_https',
    title: 'HTTP redirects to HTTPS',
    description:
      'The http:// address redirects to HTTPS, so the HTTPS site is what was scanned and scored. Visitors who type the http:// address are upgraded automatically.',
    // No query string or fragment: they can carry tokens, and this text reaches shared reports.
    evidence: `Requested ${stripUrlQuery(requested.toString())}; final URL after redirects: ${stripUrlQuery(finalUrl)}`,
    location: stripUrlQuery(requested.toString()),
    remediation:
      'Nothing to fix. To skip the insecure first request entirely, send Strict-Transport-Security on HTTPS responses and consider HSTS preload.',
  };
}

export async function runExposureScan(
  rawUrl: string,
  options: ScanEngineOptions,
): Promise<ScanReport> {
  const started = Date.now();
  const scanId = randomUUID();
  const mode = options.mode;
  const maxPages = options.maxPages ?? (mode === 'deep' ? 12 : 5);
  const maxBytes = options.maxResponseBytes ?? (mode === 'deep' ? 1_500_000 : 750_000);
  const timeoutMs = options.fetchTimeoutMs ?? 12_000;
  const ua = SCANNER_USER_AGENT;
  const tlsProbe = options.tlsProbe ?? probeTls;
  const tlsTimeoutMs = options.tlsTimeoutMs ?? Math.min(timeoutMs, TLS_PROBE_TIMEOUT_MS);

  const target = await validateScanTarget(rawUrl);
  const budget = createBudget(options.deadlineMs ?? SCAN_DEADLINE_MS);

  // robots.txt is decided FIRST: the target page GET, the TLS handshake and every probe only start
  // once it allows us. It has a short time limit and fails open (unreachable or slow robots.txt
  // means we proceed, as Google does), so it costs at most ROBOTS_TIMEOUT_MS.
  const robotsAllowed = await isAllowedByRobots(
    target,
    ua,
    budget.timeout(options.robotsTimeoutMs ?? ROBOTS_TIMEOUT_MS),
  );
  if (!robotsAllowed) {
    throw new SsrfBlockedError('Disallowed by robots.txt');
  }

  let tlsCheck =
    target.protocol === 'https:' ? runTlsCheck(target, tlsProbe, tlsTimeoutMs, budget) : null;
  const pageAbort = new AbortController();
  const page = settle(
    fetchTargetPage(
      target.toString(),
      { maxBytes, maxRedirects: 3, userAgent: ua },
      timeoutMs,
      options.pageHedgeMs ?? PAGE_HEDGE_MS,
      budget,
      pageAbort.signal,
    ),
  );

  /** Report for a site whose certificate HTTPS clients reject: TLS findings only, page checks skipped. */
  const certFailureReport = (failure: FetchFailure, tls: TlsCheckResult | null): ScanReport => {
    const probeFindings = tls?.findings ?? [];
    const location = `${target.hostname}:${target.port || 443}`;
    const certFinding = findingForCertFailure(failure, location, {
      alreadyReportsExpiry: probeFindings.some(
        (f) => f.severity === 'critical' && /expired/i.test(f.title),
      ),
    });
    const partialFindings = dedupeFindings([
      ...(certFinding ? [certFinding] : []),
      ...probeFindings,
    ]);
    return {
      meta: {
        scanId,
        targetUrl: target.toString(),
        scannedUrl: stripUrlQuery(target.toString()),
        mode,
        startedAt: new Date(started).toISOString(),
        completedAt: new Date().toISOString(),
        pagesFetched: 0,
        durationMs: Date.now() - started,
        partial: {
          reason: failure.kind,
          message: `We couldn't load this page because ${failure.message}. Page, header, secret and path checks were skipped; the TLS findings below still apply.`,
          skippedChecks: [
            'security headers',
            'secrets in page and scripts',
            'exposed paths',
            'backend signals',
          ],
        },
      },
      summary: { ...countBySeverity(partialFindings), score: scoreFromFindings(partialFindings) },
      findings: partialFindings,
      disclaimers: [
        'Partial scan: the page could not be loaded, so only certificate and TLS checks ran.',
        'Passive scan only; not a penetration test or guarantee of security.',
      ],
      ...(tls ? { tls: tls.summary } : {}),
    };
  };

  // A certificate the handshake already rejected decides the outcome: the page fetch checks the
  // same certificate and can only fail on it (or hang on a flaky host), so don't wait for it.
  const rejectedByHandshake = tlsCheck
    ? await Promise.race([tlsCheck.then((t) => (t.trustError ? t : null)), page.then(() => null)])
    : null;
  if (rejectedByHandshake?.trustError) {
    pageAbort.abort();
    return certFailureReport(
      classifyCertVerifyError(rejectedByHandshake.trustError),
      rejectedByHandshake,
    );
  }

  const mainResult = await page;
  if (!mainResult.ok) {
    const error = mainResult.error;
    // Blocked targets (and redirects to a domain that does not resolve) keep their dedicated error.
    if (error instanceof SsrfBlockedError) throw error;
    const failure = classifyFetchError(error);
    const pageSawCertFailure = isCertificateFailure(failure.kind);
    let tls: TlsCheckResult | null = null;
    if (tlsCheck) {
      tls = pageSawCertFailure
        ? ((await within(tlsCheck, CERT_REPORT_TLS_GRACE_MS)) ??
          tlsProbeFailure(
            target,
            new Error('TLS handshake did not finish within the scan time limit'),
          ))
        : await tlsCheck;
    }
    // Broken certificate, seen by the page fetch itself or by the handshake (when the fetch timed out
    // or was reset before it got that far). We deliberately do NOT retry ignoring certificate errors.
    const certFailure = pageSawCertFailure
      ? failure
      : tls?.trustError
        ? classifyCertVerifyError(tls.trustError)
        : null;
    if (!certFailure) {
      // Never leak the raw error: it carries stack traces and internals.
      console.warn(
        `[scanner] page fetch failed for ${target.hostname}: ${failure.kind} ${failure.code ?? ''}`,
      );
      const http = httpErrorForFailure(failure);
      throw new ScanFetchError(http.status, http.code, http.error);
    }
    return certFailureReport(certFailure, tls);
  }

  const main = mainResult.value;
  const findings: ScanFinding[] = [];
  let pagesFetched = 1;
  const fetchedUrls = new Set<string>([main.url]);
  const scriptUrls: string[] = [];
  let skippedForTime = false;

  /** safeFetch bounded by the scan budget; null (and a "slow site" note) once the budget is spent. */
  const budgetedFetch = async (
    url: string,
    opts: Omit<SafeFetchOptions, 'timeoutMs' | 'userAgent'>,
  ) => {
    if (budget.remaining() < MIN_STEP_MS) {
      skippedForTime = true;
      return null;
    }
    return safeFetch(url, { ...opts, userAgent: ua, timeoutMs: budget.timeout(timeoutMs) });
  };

  const finalUrl = new URL(main.url);
  const isHttps = finalUrl.protocol === 'https:';
  findings.push(...analyzeSecurityHeaders(main.headers, main.url, isHttps));
  if (target.protocol === 'http:' && isHttps) findings.push(httpsRedirectFinding(target, main.url));
  // Fingerprints of the values the secret rules reported, so the public-env check can skip them.
  const reportedSecretValues = new Set<string>();
  const weakNotes: WeakNotes = { notes: new Map(), superseded: new Set() };
  findings.push(...scanTextForSecrets(main.bodyText, main.url, reportedSecretValues, weakNotes));
  // Passive checks on the response already fetched: no extra request to the target.
  findings.push(...analyzeCookies(main.headers, main.url, isHttps));
  // The page is walked once; mixed content and SRI share the tag list.
  const pageTags = extractTags(main.bodyText, PAGE_TAG_NAMES);
  findings.push(...analyzeMixedContent(pageTags, main.url, isHttps, main.headers));
  findings.push(...analyzeSri(pageTags, main.url));

  // Email/DNS hygiene: DNS lookups only (never the target), in parallel with everything below,
  // bounded by the scan budget. A failed or slow lookup yields no finding.
  const dnsTimeoutMs = budget.timeout(DNS_LOOKUP_TIMEOUT_MS);
  const dnsFindings: Promise<ScanFinding[]> =
    dnsTimeoutMs >= MIN_STEP_MS
      ? analyzeDnsHygiene(
          finalUrl.hostname,
          options.dnsResolver ?? createSystemDnsResolver(dnsTimeoutMs),
          dnsTimeoutMs,
        ).catch(() => [])
      : Promise.resolve([]);

  // http:// target that redirected to https: check the host that actually serves TLS.
  if (!tlsCheck && isHttps) tlsCheck = runTlsCheck(finalUrl, tlsProbe, tlsTimeoutMs, budget);
  const tls = tlsCheck ? await tlsCheck : null;
  if (tls) findings.push(...tls.findings);

  const backend = detectBackendSignals(main.bodyText);
  findings.push(...findingsFromBackendSignals(backend, main.url));

  SCRIPT_SRC_RE.lastIndex = 0;
  let sm: RegExpExecArray | null;
  while ((sm = SCRIPT_SRC_RE.exec(main.bodyText)) !== null) {
    try {
      const scriptUrl = new URL(sm[1], main.url).toString();
      scriptUrls.push(scriptUrl);
    } catch {
      /* ignore */
    }
  }

  // Source maps (quick: linked only; deep: also probe .map alongside scripts)
  const mapUrls = new Set<string>();
  const sourceMapComment = /\/\/# sourceMappingURL=([^\s]+)/g;
  let mapm: RegExpExecArray | null;
  while ((mapm = sourceMapComment.exec(main.bodyText)) !== null) {
    try {
      mapUrls.add(new URL(mapm[1], main.url).toString());
    } catch {
      /* ignore */
    }
  }

  const pagesBudget = maxPages - 1;
  const toFetch = [...new Set([...scriptUrls.slice(0, mode === 'deep' ? 8 : 3), ...mapUrls])].slice(
    0,
    pagesBudget,
  );

  // Source maps found via JS files (deep mode) are probed on top of the page budget, up to a small cap,
  // so they do not starve the sensitive-path probes below.
  let jsMapsFetched = 0;
  const queue: string[] = [...toFetch];
  const queued = new Set<string>(queue);
  const queueJsLinkedMaps = (asset: { url: string; bodyText: string }): void => {
    if (mode !== 'deep' || isSourceMapUrl(asset.url)) return;
    const candidates = extractSourceMapUrls(asset.bodyText, asset.url);
    // A bundle larger than the byte cap loses its trailing sourceMappingURL comment; try the usual <file>.map.
    const fallback = candidates.length === 0 ? conventionalMapUrl(asset.url) : null;
    for (const candidate of fallback ? [fallback] : candidates) {
      if (queued.has(candidate) || fetchedUrls.has(candidate)) continue;
      queued.add(candidate);
      queue.push(candidate);
    }
  };

  while (queue.length > 0) {
    const u = queue.shift()!;
    const isJsLinkedMap = !toFetch.includes(u);
    if (isJsLinkedMap) {
      if (jsMapsFetched >= MAX_JS_LINKED_SOURCE_MAPS) continue;
    } else if (pagesFetched - jsMapsFetched >= maxPages) {
      continue;
    }
    if (fetchedUrls.has(u)) continue;
    try {
      const asset = await budgetedFetch(u, { maxBytes, maxRedirects: 2 });
      if (!asset) break;
      pagesFetched += 1;
      if (isJsLinkedMap) jsMapsFetched += 1;
      fetchedUrls.add(asset.url);
      findings.push(
        ...scanTextForSecrets(asset.bodyText, asset.url, reportedSecretValues, weakNotes),
      );
      queueJsLinkedMaps(asset);

      if (
        mode === 'deep' &&
        isSourceMapUrl(asset.url) &&
        looksLikeSourceMap(asset.status, asset.bodyText)
      ) {
        findings.push({
          id: randomUUID(),
          severity: SOURCE_MAP_SEVERITY,
          category: 'exposed_path',
          title: 'Source map publicly accessible',
          description: 'Source maps can reveal original source and embedded secrets.',
          evidence: `Fetched ${asset.url}: HTTP ${asset.status}, ${asset.bodyText.length} bytes read (source content not stored).`,
          location: asset.url,
          remediation: 'Disable source maps in production or restrict access to build artifacts.',
        });
      }
    } catch {
      /* skip failed asset */
    }
  }

  // Path probes go to the origin that was scanned when the redirect stayed on the same host
  // (http -> https upgrade); a redirect to another host never redirects the probes there.
  const probeOrigin = finalUrl.hostname === target.hostname ? finalUrl.origin : target.origin;
  const probes =
    mode === 'deep'
      ? SENSITIVE_PATH_PROBES
      : // Quick scan: only high-signal paths
        SENSITIVE_PATH_PROBES.filter((p) => QUICK_PATH_PROBES.includes(p.path));
  for (const probe of probes) {
    if (pagesFetched - jsMapsFetched >= maxPages) break;
    const probeUrl = new URL(probe.path, probeOrigin).toString();
    try {
      const res = await budgetedFetch(probeUrl, {
        maxBytes: mode === 'deep' ? (probe.maxBytes ?? 32_000) : 16_000,
        maxRedirects: 1,
      });
      if (!res) break;
      pagesFetched += 1;
      const finding = evaluatePathProbe(
        probe,
        res.status,
        res.bodyText,
        res.url,
        res.headers.get('content-type') ?? undefined,
      );
      if (finding) findings.push(finding);
      findings.push(
        ...secretsInProbeBody(res.status, res.bodyText, res.url, reportedSecretValues, weakNotes),
      );
    } catch {
      /* ignore probe errors */
    }
  }

  // Secret-named public env variables in the home page's own data payloads (no extra request).
  // Last, so a value another secret rule reported in a script or probe is not reported twice.
  findings.push(...scanPublicEnvNames(main.bodyText, main.url, reportedSecretValues, weakNotes));
  if (weakNotes.superseded.size > 0) {
    for (let i = findings.length - 1; i >= 0; i -= 1) {
      if (weakNotes.superseded.has(findings[i])) findings.splice(i, 1);
    }
  }

  // AI-readiness ("agent exposure"): reuses the robots.txt and home page already fetched. Quick
  // mode adds at most AI_QUICK_MAX_PROBES GETs, all through budgetedFetch (pinned safeFetch).
  // Its security findings (llms.txt leaks, schema and manifest exposure) join `findings`; its score
  // is separate and never feeds the security score.
  const ai = await runAiReadiness({
    origin: probeOrigin,
    mode,
    pageHtml: main.bodyText,
    robotsText: recallRobotsText(target.origin),
    fetchProbe: async (url, probeMaxBytes) => {
      const res = await budgetedFetch(url, { maxBytes: probeMaxBytes, maxRedirects: 1 });
      return res
        ? { url: res.url, status: res.status, bodyText: res.bodyText, contentType: res.contentType }
        : null;
    },
  });
  findings.push(...ai.findings);

  // Deep mode only: note a published security.txt. Quick mode never requests it (0 extra GETs).
  // Runs after the AI-readiness probes so a slow /.well-known/ can never starve them.
  let securityTxtProbes = 0;
  if (mode === 'deep') {
    try {
      const res = await budgetedFetch(new URL(SECURITY_TXT_PATH, probeOrigin).toString(), {
        maxBytes: 16_000,
        maxRedirects: 1,
      });
      if (res) {
        securityTxtProbes = 1;
        const note = evaluateSecurityTxt(res.status, res.bodyText, res.url, res.contentType);
        if (note) findings.push(note);
      }
    } catch {
      /* ignore */
    }
  }

  if (mode === 'deep' && backend.supabaseUrl && backend.supabaseAnonKey) {
    if (budget.remaining() < MIN_STEP_MS) {
      skippedForTime = true;
    } else {
      const rlsFinding = await probeSupabaseRls(
        backend.supabaseUrl,
        backend.supabaseAnonKey,
        fetch,
        budget.timeout(timeoutMs),
      );
      if (rlsFinding) findings.push(rlsFinding);
    }
  }

  findings.push(...(await dnsFindings));
  const deduped = dedupeFindings(findings);
  const completedAt = new Date().toISOString();

  return {
    meta: {
      scanId,
      targetUrl: target.toString(),
      scannedUrl: stripUrlQuery(main.url),
      mode,
      startedAt: new Date(started).toISOString(),
      completedAt,
      pagesFetched,
      probesFetched: ai.probes + securityTxtProbes,
      durationMs: Date.now() - started,
    },
    summary: {
      ...countBySeverity(deduped),
      score: scoreFromFindings(deduped),
    },
    findings: deduped,
    disclaimers: [
      'Passive scan only; not a penetration test or guarantee of security.',
      'Secrets are reported with redacted previews only; plaintext secrets are not stored.',
      'Verify findings before remediation; some patterns may be test fixtures.',
      ...(skippedForTime ? [SLOW_SITE_DISCLAIMER] : []),
    ],
    ...(tls ? { tls: tls.summary } : {}),
    aiReadiness: ai.summary,
  };
}

function dedupeFindings(findings: ScanFinding[]): ScanFinding[] {
  const seen = new Set<string>();
  const out: ScanFinding[] = [];
  for (const f of findings) {
    const key = `${f.category}:${f.title}:${f.location || ''}:${f.evidence.slice(0, 40)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

export { SsrfBlockedError };
