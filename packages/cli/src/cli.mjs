// Shipbadge CLI: scan a public site through the free API and print the result.
// Zero dependencies, Node 18 or newer. See USAGE for exit codes.
import { appendFileSync } from 'node:fs';

export const VERSION = '0.1.1';
export const DEFAULT_API = 'https://shipbadge.com';
export const LEVELS = ['critical', 'high', 'medium', 'low'];
const RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const REQUEST_TIMEOUT_MS = 70_000;

export const USAGE = `Usage: shipbadge <url> [options]

Run a free passive exposure scan of a public site (one you own or may test).

Options:
  --json                 Print the raw API response as JSON
  --fail-on <level>      Exit 1 when a finding at or above this level exists:
                         critical, high (default), medium, low, or none
  --api <url>            API base URL (default ${DEFAULT_API}); a path prefix is kept
  --github               Also write a job summary and outputs when run in GitHub Actions
  --allow-stale          Evaluate an older stored result when the site reached its daily scan
                         limit (by default that is exit 3, with a warning showing its age)
  -h, --help             Show this help
  -v, --version          Show the version

Use -- before a URL that starts with a dash.

Exit codes: 0 success, 1 finding at or above --fail-on, 2 usage, network or other API error,
3 rate or site limit (429), scanner busy (503) or stale result without --allow-stale,
4 unexpected internal error.`;

export const MIN_NODE_MAJOR = 18;

class UsageError extends Error {}

/** Parse argv (without node and script). Throws UsageError. */
export function parseArgs(argv) {
  const opts = {
    url: undefined,
    json: false,
    failOn: 'high',
    api: DEFAULT_API,
    github: false,
    allowStale: false,
  };
  let endOfOptions = false;
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    let inline;
    if (endOfOptions) {
      if (opts.url !== undefined) throw new UsageError('Give exactly one URL');
      opts.url = arg;
      continue;
    }
    if (arg === '--') {
      endOfOptions = true;
      continue;
    }
    if (arg.startsWith('--') && arg.includes('=')) {
      inline = arg.slice(arg.indexOf('=') + 1);
      arg = arg.slice(0, arg.indexOf('='));
    }
    const value = () => {
      const v = inline ?? argv[++i];
      if (v === undefined || (inline === undefined && v.startsWith('--'))) {
        throw new UsageError(`${arg} needs a value`);
      }
      return v;
    };
    switch (arg) {
      case '-h':
      case '--help':
        opts.help = true;
        break;
      case '-v':
      case '--version':
        opts.version = true;
        break;
      case '--json':
        opts.json = true;
        break;
      case '--github':
        opts.github = true;
        break;
      case '--allow-stale':
        opts.allowStale = true;
        break;
      case '--fail-on': {
        const level = value().toLowerCase();
        if (level !== 'none' && !LEVELS.includes(level)) {
          throw new UsageError(`--fail-on must be one of ${[...LEVELS, 'none'].join(', ')}`);
        }
        opts.failOn = level;
        break;
      }
      case '--api':
        opts.api = value();
        break;
      default:
        if (arg.startsWith('-')) throw new UsageError(`Unknown option: ${arg}`);
        if (opts.url !== undefined) throw new UsageError('Give exactly one URL');
        opts.url = arg;
    }
  }
  if (!opts.help && !opts.version && !opts.url) throw new UsageError('Missing URL');
  if (!opts.help && !opts.version) {
    try {
      const u = new URL(opts.api);
      if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('protocol');
    } catch {
      throw new UsageError('--api must be an http(s) URL');
    }
  }
  return opts;
}

/** Printable text only: control characters (escape sequences, newlines) in site-derived text become spaces. */
export function clean(value) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
}

/** The API endpoint URL: the base's path (and query) are kept, `/api/scan` is appended. */
export function scanEndpoint(api, path = '/api/scan') {
  const u = new URL(api);
  u.pathname = `${u.pathname.replace(/\/+$/, '')}${path}`;
  u.hash = '';
  return u;
}

/** Findings sorted worst first, without info-level notes. */
function listedFindings(report) {
  return (report.findings ?? [])
    .filter((f) => f.severity !== 'info')
    .sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9));
}

/** The findings at or above a level ('none' means no failing level). */
export function failingFindings(report, failOn) {
  if (failOn === 'none') return [];
  const max = RANK[failOn];
  return (report.findings ?? []).filter((f) => (RANK[f.severity] ?? 9) <= max);
}

/** "5 minutes", "3 hours 12 minutes", "1 day 2 hours": how old a stored result is. */
export function describeAge(ms) {
  const minutes = Math.max(0, Math.round(ms / 60_000));
  const plural = (n, unit) => `${n} ${unit}${n === 1 ? '' : 's'}`;
  if (minutes < 60) return plural(minutes, 'minute');
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    const rest = minutes % 60;
    return rest ? `${plural(hours, 'hour')} ${plural(rest, 'minute')}` : plural(hours, 'hour');
  }
  const days = Math.floor(hours / 24);
  const restHours = hours % 24;
  return restHours ? `${plural(days, 'day')} ${plural(restHours, 'hour')}` : plural(days, 'day');
}

/** "<ISO time> (<age> old)" for a stored result, or null when its time is unusable. */
export function storedResultAge(body, now) {
  const t = Date.parse(body?.cachedAt ?? '');
  if (!Number.isFinite(t)) return null;
  return `${clean(new Date(t).toISOString())} (${describeAge(now - t)} old)`;
}

export function formatText(body, apiBase, now = Date.now()) {
  const site = new URL(apiBase).origin;
  const r = body.report;
  const s = r.summary;
  const out = [];
  out.push(
    `Shipbadge scan of ${clean(r.meta?.scannedUrl ?? r.meta?.targetUrl)}${
      body.stale
        ? ` (stale result from ${storedResultAge(body, now) ?? 'an earlier scan'}: this site reached its daily scan limit)`
        : body.cached
          ? ' (cached result)'
          : ''
    }`,
  );
  out.push(`  Security score: ${Number(s.score)}/100`);
  if (typeof r.aiReadiness?.score === 'number')
    out.push(`  AI-ready score: ${Number(r.aiReadiness.score)}/100`);
  out.push(
    `  Findings: ${Number(s.critical)} critical, ${Number(s.high)} high, ${Number(s.medium)} medium, ${Number(s.low)} low, ${Number(s.info)} info`,
  );
  const findings = listedFindings(r);
  if (findings.length) {
    out.push('', 'Findings:');
    for (const f of findings) {
      out.push(`  [${clean(f.severity).toUpperCase()}] ${clean(f.title)}`);
      if (f.location) out.push(`    Where: ${clean(f.location)}`);
      if (f.remediation) out.push(`    Fix:   ${clean(f.remediation)}`);
    }
  } else {
    out.push('', 'No findings above info level.');
  }
  out.push('', `How scores work: ${site}/methodology`);
  return out.join('\n');
}

/** Text for a Markdown table cell: control characters removed, HTML and Markdown syntax escaped. */
export const cell = (t) =>
  clean(t)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/[\\`*_[\]()|!~#]/g, '\\$&');

export function formatMarkdown(body, apiBase, now = Date.now()) {
  const r = body.report;
  const s = r.summary;
  const out = [`### Shipbadge scan: ${cell(r.meta?.scannedUrl ?? r.meta?.targetUrl)}`, ''];
  if (body.stale || body.cached) {
    const age = storedResultAge(body, now);
    out.push(
      body.stale
        ? `> Stale result: this site reached its daily scan limit, so this is its latest stored result${age ? `, from ${cell(age)}` : ''}.`
        : `> Cached result${age ? ` from ${cell(age)}` : ''}.`,
      '',
    );
  }
  out.push('| Security score | AI-ready score | Critical | High | Medium | Low |');
  out.push('| --- | --- | --- | --- | --- | --- |');
  out.push(
    `| ${Number(s.score)}/100 | ${typeof r.aiReadiness?.score === 'number' ? `${Number(r.aiReadiness.score)}/100` : 'n/a'} | ${Number(s.critical)} | ${Number(s.high)} | ${Number(s.medium)} | ${Number(s.low)} |`,
  );
  const findings = listedFindings(r);
  if (findings.length) {
    out.push('', '| Severity | Finding | Fix |', '| --- | --- | --- |');
    for (const f of findings)
      out.push(`| ${cell(f.severity)} | ${cell(f.title)} | ${cell(f.remediation)} |`);
  } else {
    out.push('', 'No findings above info level.');
  }
  out.push('', `[How scores work](${new URL(apiBase).origin}/methodology)`, '');
  return out.join('\n');
}

/** Scan through the API. Returns { status, body, retryAfter }; throws on a network failure. */
async function requestScan(fetchFn, api, url) {
  const res = await fetchFn(scanEndpoint(api).href, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `shipbadge-cli/${VERSION}` },
    body: JSON.stringify({ url }),
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  let body = null;
  try {
    body = await res.json();
  } catch {
    /* not JSON */
  }
  return { status: res.status, body, retryAfter: res.headers.get('retry-after') };
}

/** Write the GitHub job summary and outputs. The score is forced to a number: nothing else is written. */
function writeGithub(body, env, apiBase, now) {
  if (env.GITHUB_STEP_SUMMARY) {
    appendFileSync(env.GITHUB_STEP_SUMMARY, `${formatMarkdown(body, apiBase, now)}\n`);
  }
  if (env.GITHUB_OUTPUT) {
    const lines = [];
    for (const [name, value] of [
      ['score', body.report.summary?.score],
      ['ai-score', body.report.aiReadiness?.score],
    ]) {
      const n = Number(value);
      if (Number.isFinite(n)) lines.push(`${name}=${Math.round(n)}`);
    }
    if (lines.length) appendFileSync(env.GITHUB_OUTPUT, `${lines.join('\n')}\n`);
  }
}

/**
 * Run the CLI. `io` is injectable for tests: { fetch, stdout, stderr, env, nodeVersion }.
 * Returns the exit code; an unexpected failure is 4, never 1 (1 means "findings").
 */
export async function main(argv, io = {}) {
  const stderr = io.stderr ?? ((t) => process.stderr.write(`${t}\n`));
  try {
    return await run(argv, io);
  } catch (error) {
    stderr(
      `shipbadge: unexpected error (${clean(error instanceof Error ? error.message : error)})`,
    );
    return 4;
  }
}

async function run(argv, io) {
  const fetchFn = io.fetch ?? globalThis.fetch;
  const stdout = io.stdout ?? ((t) => process.stdout.write(`${t}\n`));
  const stderr = io.stderr ?? ((t) => process.stderr.write(`${t}\n`));
  const env = io.env ?? process.env;
  const now = io.now ?? Date.now();

  const major = Number((io.nodeVersion ?? process.versions.node).split('.')[0]);
  if (!(major >= MIN_NODE_MAJOR) || typeof fetchFn !== 'function') {
    stderr(
      `shipbadge: Node ${MIN_NODE_MAJOR} or newer is required (this is Node ${io.nodeVersion ?? process.versions.node}).`,
    );
    return 2;
  }

  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    stderr(`shipbadge: ${error.message}\n\n${USAGE}`);
    return 2;
  }
  if (opts.help) {
    stdout(USAGE);
    return 0;
  }
  if (opts.version) {
    stdout(VERSION);
    return 0;
  }

  let result;
  try {
    result = await requestScan(fetchFn, opts.api, opts.url);
  } catch (error) {
    stderr(
      `shipbadge: could not reach ${new URL(opts.api).origin} (${clean(error instanceof Error ? error.message : 'network error')})`,
    );
    return 2;
  }
  const { status, body, retryAfter } = result;

  if (status === 429 || status === 503) {
    const busy = status === 503 || body?.code === 'SCANNER_BUSY';
    const burst = body?.code === 'RATE_LIMITED_BURST';
    const targetLimit = body?.code === 'TARGET_LIMIT';
    stderr(
      targetLimit
        ? `shipbadge: this site has reached today's scan limit and there is no recent report to show${retryAfter ? `; retry in ${clean(retryAfter)} s` : ''}. This is not a finding; try again after the UTC day resets.`
        : busy
          ? `shipbadge: the scanner is busy right now${retryAfter ? `; retry in ${clean(retryAfter)} s` : ''}. This is not a finding; try again shortly.`
          : burst
            ? 'shipbadge: too many requests in a short time. Wait a few seconds and try again.'
            : `shipbadge: rate limited. The free scan limit is per IP address (a few scans per day)${retryAfter ? `; retry in ${clean(retryAfter)} s` : ''}. CI runners often share an address, so a limit hit there is not always your own usage.`,
    );
    return 3;
  }
  if (status === 403 && !body) {
    // The platform firewall answers addresses such as http://localhost:3000 or http://10.0.0.1 with a
    // bare HTML 403, before the request reaches the scanner.
    stderr(
      `shipbadge: the firewall blocked ${clean(opts.url)} (HTTP 403). This usually means a private, local or IP address. Scan a public site by its https URL.`,
    );
    return 2;
  }
  if (status !== 200 || !body?.success || !body.report) {
    stderr(
      `shipbadge: ${clean(body?.error ?? `the API answered HTTP ${status}`)}${body?.code ? ` (${clean(body.code)})` : ''}`,
    );
    return 2;
  }

  // A stale result (the site reached its daily scan limit) is not a scan made now: by default it is
  // not evaluated, so a CI gate never passes or fails on yesterday's report without being told.
  if (body.stale === true && !opts.allowStale) {
    stderr(
      `shipbadge: this site reached its daily scan limit, so only a stale result is available (from ${storedResultAge(body, now) ?? 'an earlier scan'}). It was not evaluated. Try again after the UTC day resets, or pass --allow-stale to evaluate it anyway.`,
    );
    return 3;
  }

  const fails = failingFindings(body.report, opts.failOn);
  stdout(opts.json ? JSON.stringify(body, null, 2) : formatText(body, opts.api, now));
  if (opts.failOn !== 'none' && fails.length) {
    stderr(
      `shipbadge: ${fails.length} finding${fails.length === 1 ? '' : 's'} at or above "${opts.failOn}"`,
    );
  }

  if (opts.github) {
    try {
      writeGithub(body, env, opts.api, now);
    } catch (error) {
      stderr(
        `shipbadge: could not write the GitHub summary (${clean(error instanceof Error ? error.message : 'error')})`,
      );
    }
  }
  return fails.length ? 1 : 0;
}
