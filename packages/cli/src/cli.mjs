// Deploylens CLI: scan a public site through the free API and print the result.
// Zero dependencies, Node 20 or newer. Exit codes: 0 ok, 1 finding at or above --fail-on,
// 2 usage or network or server error, 3 rate limited.
import { appendFileSync } from 'node:fs';

export const VERSION = '0.1.0';
export const DEFAULT_API = 'https://deploylens.app';
export const LEVELS = ['critical', 'high', 'medium', 'low'];
const RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const REQUEST_TIMEOUT_MS = 70_000;

export const USAGE = `Usage: deploylens <url> [options]

Run a free passive exposure scan of a public site (one you own or may test).

Options:
  --json                 Print the raw API response as JSON
  --fail-on <level>      Exit 1 when a finding at or above this level exists:
                         critical, high (default), medium, low, or none
  --api <url>            API base URL (default ${DEFAULT_API})
  --github               Also write a job summary and outputs when run in GitHub Actions
  -h, --help             Show this help
  -v, --version          Show the version

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or network error,
3 rate limited (the free scan limit is per IP address).`;

class UsageError extends Error {}

/** Parse argv (without node and script). Throws UsageError. */
export function parseArgs(argv) {
  const opts = { url: undefined, json: false, failOn: 'high', api: DEFAULT_API, github: false };
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    let inline;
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
      case '--fail-on': {
        const level = value().toLowerCase();
        if (level !== 'none' && !LEVELS.includes(level)) {
          throw new UsageError(`--fail-on must be one of ${[...LEVELS, 'none'].join(', ')}`);
        }
        opts.failOn = level;
        break;
      }
      case '--api':
        opts.api = value().replace(/\/+$/, '');
        break;
      default:
        if (arg.startsWith('-')) throw new UsageError(`Unknown option: ${arg}`);
        if (opts.url !== undefined) throw new UsageError('Give exactly one URL');
        opts.url = arg;
    }
  }
  if (!opts.help && !opts.version && !opts.url) throw new UsageError('Missing URL');
  try {
    const u = new URL(opts.api);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error();
  } catch {
    if (!opts.help && !opts.version) throw new UsageError('--api must be an http(s) URL');
  }
  return opts;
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

export function formatText(body, apiBase) {
  const r = body.report;
  const s = r.summary;
  const out = [];
  out.push(
    `Deploylens scan of ${r.meta?.scannedUrl ?? r.meta?.targetUrl}${body.cached ? ' (cached result)' : ''}`,
  );
  out.push(`  Security score: ${s.score}/100`);
  if (typeof r.aiReadiness?.score === 'number')
    out.push(`  AI-ready score: ${r.aiReadiness.score}/100`);
  out.push(
    `  Findings: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low, ${s.info} info`,
  );
  const findings = listedFindings(r);
  if (findings.length) {
    out.push('', 'Findings:');
    for (const f of findings) {
      out.push(`  [${f.severity.toUpperCase()}] ${f.title}`);
      if (f.location) out.push(`    Where: ${f.location}`);
      if (f.remediation) out.push(`    Fix:   ${f.remediation}`);
    }
  } else {
    out.push('', 'No findings above info level.');
  }
  out.push('', `How scores work: ${apiBase}/methodology`);
  return out.join('\n');
}

const cell = (t) =>
  String(t ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');

export function formatMarkdown(body, apiBase) {
  const r = body.report;
  const s = r.summary;
  const out = [`### Deploylens scan: ${cell(r.meta?.scannedUrl ?? r.meta?.targetUrl)}`, ''];
  out.push('| Security score | AI-ready score | Critical | High | Medium | Low |');
  out.push('| --- | --- | --- | --- | --- | --- |');
  out.push(
    `| ${s.score}/100 | ${typeof r.aiReadiness?.score === 'number' ? `${r.aiReadiness.score}/100` : 'n/a'} | ${s.critical} | ${s.high} | ${s.medium} | ${s.low} |`,
  );
  const findings = listedFindings(r);
  if (findings.length) {
    out.push('', '| Severity | Finding | Fix |', '| --- | --- | --- |');
    for (const f of findings)
      out.push(`| ${f.severity} | ${cell(f.title)} | ${cell(f.remediation)} |`);
  } else {
    out.push('', 'No findings above info level.');
  }
  out.push('', `[How scores work](${apiBase}/methodology)`, '');
  return out.join('\n');
}

/** Scan through the API. Returns { status, body, retryAfter }; throws on a network failure. */
async function requestScan(fetchFn, api, url) {
  const res = await fetchFn(`${api}/api/scan`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `deploylens-cli/${VERSION}` },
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

/**
 * Run the CLI. `io` is injectable for tests: { fetch, stdout, stderr, env }. Returns the exit code.
 */
export async function main(argv, io = {}) {
  const fetchFn = io.fetch ?? globalThis.fetch;
  const stdout = io.stdout ?? ((t) => process.stdout.write(`${t}\n`));
  const stderr = io.stderr ?? ((t) => process.stderr.write(`${t}\n`));
  const env = io.env ?? process.env;

  let opts;
  try {
    opts = parseArgs(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    stderr(`deploylens: ${error.message}\n\n${USAGE}`);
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
      `deploylens: could not reach ${opts.api} (${error instanceof Error ? error.message : 'network error'})`,
    );
    return 2;
  }
  const { status, body, retryAfter } = result;

  if (status === 429) {
    const burst = body?.code === 'RATE_LIMITED_BURST';
    stderr(
      burst
        ? `deploylens: too many requests in a short time. Wait a few seconds and try again.`
        : `deploylens: rate limited. The free scan limit is per IP address (a few scans per day)${retryAfter ? `; retry in ${retryAfter} s` : ''}. CI runners often share an address, so a limit hit there is not always your own usage.`,
    );
    return 3;
  }
  if (status !== 200 || !body?.success || !body.report) {
    stderr(
      `deploylens: ${body?.error ?? `the API answered HTTP ${status}`}${body?.code ? ` (${body.code})` : ''}`,
    );
    return 2;
  }

  const fails = failingFindings(body.report, opts.failOn);
  stdout(opts.json ? JSON.stringify(body, null, 2) : formatText(body, opts.api));
  if (opts.failOn !== 'none' && fails.length) {
    stderr(
      `deploylens: ${fails.length} finding${fails.length === 1 ? '' : 's'} at or above "${opts.failOn}"`,
    );
  }

  if (opts.github) {
    try {
      if (env.GITHUB_STEP_SUMMARY)
        appendFileSync(env.GITHUB_STEP_SUMMARY, `${formatMarkdown(body, opts.api)}\n`);
      if (env.GITHUB_OUTPUT) {
        const ai = body.report.aiReadiness?.score;
        appendFileSync(
          env.GITHUB_OUTPUT,
          `score=${body.report.summary.score}\n${typeof ai === 'number' ? `ai-score=${ai}\n` : ''}`,
        );
      }
    } catch (error) {
      stderr(
        `deploylens: could not write the GitHub summary (${error instanceof Error ? error.message : 'error'})`,
      );
    }
  }
  return fails.length ? 1 : 0;
}
