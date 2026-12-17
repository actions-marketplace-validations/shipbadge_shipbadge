/** The CLI with a mocked fetch: arguments, output, exit codes and the GitHub summary. */
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import {
  main,
  VERSION,
  parseArgs,
  formatMarkdown,
  failingFindings,
  scanEndpoint,
  clean,
  cell,
  USAGE,
} from '../packages/cli/src/cli.mjs';

const finding = (severity: string, title = `${severity} finding`) => ({
  id: title,
  severity,
  title,
  remediation: `Fix the ${severity} one.`,
});
const report = (findings: unknown[]) => ({
  meta: { targetUrl: 'https://x.test/' },
  summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, score: 82 },
  findings,
  aiReadiness: { score: 71 },
});
const ok = (findings: unknown[] = [], extra = {}) => ({
  status: 200,
  body: { success: true, report: report(findings), ...extra },
});

function run(
  argv: string[],
  reply: { status: number; body?: unknown; retryAfter?: string } | Error,
  env = {},
  now?: number,
) {
  const out: string[] = [];
  const err: string[] = [];
  const calls: { url: string; init: RequestInit }[] = [];
  const fetch = async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    if (reply instanceof Error) throw reply;
    return {
      status: reply.status,
      headers: new Headers(reply.retryAfter ? { 'retry-after': reply.retryAfter } : {}),
      json: async () => {
        if (reply.body === undefined) throw new Error('not json');
        return reply.body;
      },
    };
  };
  return main(argv, {
    fetch,
    stdout: (t: string) => out.push(t),
    stderr: (t: string) => err.push(t),
    env,
    ...(now === undefined ? {} : { now }),
  }).then((code: number) => ({ code, out: out.join('\n'), err: err.join('\n'), calls }));
}

describe('published CLI and Action contracts', () => {
  const normalize = (s: string) => s.replaceAll('`', '').replace(/\s+/g, ' ');
  const docs = (file: string) => normalize(readFileSync(file, 'utf8'));
  const exits = normalize(USAGE.slice(USAGE.indexOf('Exit codes:')));

  it.each(['README.md', 'packages/cli/README.md', 'public/llms.txt', 'public/llms-full.txt'])(
    '%s agrees with --help on exit codes',
    (file) => {
      expect(exits).toContain('4 unexpected internal error');
      expect(docs(file)).toContain(exits);
    },
  );

  it('keeps the Action outputs and skip behavior in sync with the README', () => {
    const contract = docs('README.md').match(/Outputs: .*?Other exit codes pass through\./)?.[0];
    expect(contract).toContain('score (security) and ai-score (AI readiness, when available)');
    expect(contract).toContain('CLI exit 3');
    for (const file of ['public/llms.txt', 'public/llms-full.txt']) {
      expect(docs(file)).toContain(contract);
    }
  });
});

describe('arguments', () => {
  it('parses flags in both forms', () => {
    expect(parseArgs(['x.test', '--json', '--fail-on=low', '--api', 'http://h:1/'])).toMatchObject({
      url: 'x.test',
      json: true,
      failOn: 'low',
      api: 'http://h:1/',
    });
  });
  it.each([
    [[]],
    [['--bogus', 'x']],
    [['a', 'b']],
    [['a', '--fail-on', 'huge']],
    [['a', '--api']],
    [['a', '--api', 'ftp://x']],
  ])('usage error for %j exits 2 without a request', async (argv) => {
    const r = await run(argv, ok());
    expect(r.code).toBe(2);
    expect(r.calls).toHaveLength(0);
    expect(r.err).toContain('Usage:');
  });
  it('--help and --version exit 0', async () => {
    expect((await run(['--help'], ok())).code).toBe(0);
    expect((await run(['-v'], ok())).out).toMatch(/^\d+\.\d+\.\d+$/);
    expect(VERSION).toBe('0.1.1');
    expect(JSON.parse(readFileSync('packages/cli/package.json', 'utf8')).version).toBe(VERSION);
  });
});

describe('scan', () => {
  it('posts the url to /api/scan on the chosen api and prints scores and fixes', async () => {
    const r = await run(['x.test', '--api', 'http://localhost:9'], ok([finding('medium')]));
    expect(r.calls[0].url).toBe('http://localhost:9/api/scan');
    expect(JSON.parse(String(r.calls[0].init.body))).toEqual({ url: 'x.test' });
    expect(r.out).toContain('Security score: 82/100');
    expect(r.out).toContain('AI-ready score: 71/100');
    expect(r.out).toContain('Fix:   Fix the medium one.');
    expect(r.code).toBe(0); // default --fail-on high; only medium present
  });

  it('--json prints the response body', async () => {
    const r = await run(['x.test', '--json'], ok());
    expect(JSON.parse(r.out).report.summary.score).toBe(82);
  });

  it('exit 1 when a finding is at or above --fail-on', async () => {
    expect((await run(['x.test'], ok([finding('high')]))).code).toBe(1);
    expect((await run(['x.test'], ok([finding('critical')]))).code).toBe(1);
    expect((await run(['x.test', '--fail-on', 'medium'], ok([finding('medium')]))).code).toBe(1);
    expect((await run(['x.test', '--fail-on', 'none'], ok([finding('critical')]))).code).toBe(0);
    expect((await run(['x.test', '--fail-on', 'critical'], ok([finding('high')]))).code).toBe(0);
  });

  it('exit 3 on a rate limit, with the per-IP message and the retry time', async () => {
    const r = await run(['x.test'], {
      status: 429,
      body: { success: false, code: 'RATE_LIMITED' },
      retryAfter: '600',
    });
    expect(r.code).toBe(3);
    expect(r.err).toMatch(/per IP address/);
    expect(r.err).toContain('600');
  });

  it('exit 3 on TARGET_LIMIT, with a target-specific message', async () => {
    const r = await run(['x.test'], {
      status: 429,
      body: { success: false, code: 'TARGET_LIMIT' },
      retryAfter: '3600',
    });
    expect(r.code).toBe(3);
    expect(r.err).toMatch(/this site has reached today's scan limit/);
    expect(r.err).toContain('3600');
  });

  describe('a stale result (the site reached its daily scan limit)', () => {
    const NOW = Date.parse('2026-12-10T12:00:00.000Z');
    const stale = ok([finding('critical')], {
      stale: true,
      cached: true,
      cachedAt: '2026-12-10T08:48:00.000Z',
    });

    it('is exit 3 with a warning showing its age, and is not evaluated', async () => {
      const r = await run(['x.test'], stale, {}, NOW);
      expect(r.code).toBe(3);
      expect(r.err).toMatch(/stale result/);
      expect(r.err).toContain('2026-12-10T08:48:00.000Z');
      expect(r.err).toContain('3 hours 12 minutes old');
      expect(r.err).toContain('--allow-stale');
      expect(r.out).toBe(''); // nothing printed as if it were a scan made now
    });

    it('--allow-stale evaluates it anyway, and says it is stale', async () => {
      const r = await run(['x.test', '--allow-stale', '--fail-on', 'high'], stale, {}, NOW);
      expect(r.code).toBe(1); // the critical finding in the old report counts
      expect(r.out).toMatch(
        /stale result from 2026-12-10T08:48:00.000Z \(3 hours 12 minutes old\)/,
      );
    });

    it('the GitHub summary shows when the stored result is from, and how old it is', async () => {
      const dir = mkdtempSync(join(tmpdir(), 'dl-cli-'));
      const env = { GITHUB_STEP_SUMMARY: join(dir, 'summary.md') };
      await run(['x.test', '--allow-stale', '--github'], stale, env, NOW);
      const md = readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
      expect(md).toContain('Stale result');
      expect(md).toContain('2026-12-10T08:48:00.000Z');
      expect(md).toContain('3 hours 12 minutes old');
    });

    it('a plain cached result also shows its time and age in the summary', async () => {
      const dir = mkdtempSync(join(tmpdir(), 'dl-cli-'));
      const env = { GITHUB_STEP_SUMMARY: join(dir, 'summary.md') };
      await run(
        ['x.test', '--github'],
        ok([finding('low')], { cached: true, cachedAt: '2026-12-10T11:55:00.000Z' }),
        env,
        NOW,
      );
      expect(readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8')).toContain('5 minutes old');
    });
  });

  it('exit 3 for the burst limit too', async () => {
    const r = await run(['x.test'], {
      status: 429,
      body: { success: false, code: 'RATE_LIMITED_BURST' },
    });
    expect(r.code).toBe(3);
  });

  it('exit 2 on network errors, API errors and non-JSON answers', async () => {
    expect((await run(['x.test'], new Error('ECONNREFUSED'))).code).toBe(2);
    const bad = await run(['x.test'], {
      status: 400,
      body: { success: false, error: 'Bad URL.', code: 'INVALID_URL' },
    });
    expect(bad.code).toBe(2);
    expect(bad.err).toContain('Bad URL.');
    expect((await run(['x.test'], { status: 502 })).code).toBe(2);
  });

  it('exit 2 with a friendly message when the firewall answers 403 without JSON', async () => {
    const r = await run(['http://169.254.169.254'], { status: 403 });
    expect(r.code).toBe(2);
    expect(r.err).toContain('usually means a private, local or IP address');
    expect(r.err).toContain('Scan a public site by its https URL');
    expect(r.err).not.toContain('API answered');
  });
  it('keeps the API error text for a 403 that does carry a JSON body', async () => {
    const r = await run(['x.test'], { status: 403, body: { success: false, error: 'Nope.' } });
    expect(r.code).toBe(2);
    expect(r.err).toContain('Nope.');
  });
});

describe('GitHub output', () => {
  it('--github appends a summary and the score output', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dl-cli-'));
    const env = {
      GITHUB_STEP_SUMMARY: join(dir, 'summary.md'),
      GITHUB_OUTPUT: join(dir, 'out.txt'),
    };
    const r = await run(['x.test', '--github'], ok([finding('low', 'a | b')]), env);
    expect(r.code).toBe(0);
    const md = readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
    expect(md).toContain('| 82/100 | 71/100 |');
    expect(md).toContain('a \\| b'); // pipes are escaped so the table holds
    expect(readFileSync(env.GITHUB_OUTPUT, 'utf8')).toBe('score=82\nai-score=71\n');
  });

  it('formatMarkdown handles a clean report', () => {
    expect(formatMarkdown({ report: report([]) }, 'https://a.test')).toContain(
      'No findings above info level.',
    );
  });
  it('failingFindings respects the level order', () => {
    expect(failingFindings(report([finding('low'), finding('high')]), 'medium')).toHaveLength(1);
  });
});

describe('hardening', () => {
  it('503 SCANNER_BUSY is exit 3 like a rate limit, not a failure', async () => {
    const r = await run(['x.test'], {
      status: 503,
      body: { success: false, code: 'SCANNER_BUSY' },
      retryAfter: '5',
    });
    expect(r.code).toBe(3);
    expect(r.err).toMatch(/busy/);
  });

  it('an unexpected crash is exit 4, never 1', async () => {
    const r = await run(['x.test'], {
      status: 200,
      body: { success: true, report: { summary: null } },
    });
    expect(r.code).toBe(4);
    expect(r.err).toContain('unexpected error');
  });

  it('refuses a Node older than 18 with exit 2', async () => {
    const out: string[] = [];
    const code = await main(['x.test'], {
      stderr: (t: string) => out.push(t),
      nodeVersion: '16.20.0',
      fetch: async () => ({}),
    });
    expect(code).toBe(2);
    expect(out.join()).toMatch(/Node 18/);
  });

  it('-- ends options so a URL can start with a dash', () => {
    expect(parseArgs(['--json', '--', '-odd.test'])).toMatchObject({
      url: '-odd.test',
      json: true,
    });
    expect(() => parseArgs(['--', 'a', 'b'])).toThrow(/exactly one/);
  });

  it('keeps a path prefix and query on the --api base', () => {
    expect(scanEndpoint('https://h.test/prefix/?k=1').href).toBe(
      'https://h.test/prefix/api/scan?k=1',
    );
    expect(scanEndpoint('http://127.0.0.1:9').href).toBe('http://127.0.0.1:9/api/scan');
  });

  it('a path-prefixed --api is requested at the prefixed URL', async () => {
    const r = await run(['x.test', '--api', 'https://h.test/p/'], ok());
    expect(r.calls[0].url).toBe('https://h.test/p/api/scan');
  });

  it('strips control characters from printed finding text', async () => {
    const evil = {
      ...finding('low'),
      title: 'Bad\u001b[31m title\nline2',
      remediation: 'Fix\u0007 it',
    };
    const r = await run(['x.test'], ok([evil]));
    expect(r.out).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f]/);
    expect(clean('a\u2028b')).toBe('a b');
  });

  it('escapes Markdown links and HTML in the job summary', () => {
    const md = cell('[click](https://evil.test) <img src=x onerror=1> `code` | * _');
    expect(md).not.toMatch(/<img|\]\(/);
    expect(md).toContain('&lt;img');
    expect(md).toContain('\\[click\\]\\(');
  });

  it('writes only numbers to GITHUB_OUTPUT, even for a hostile score', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dl-cli-'));
    const env = { GITHUB_OUTPUT: join(dir, 'out.txt') };
    const body = {
      success: true,
      report: { ...report([]), summary: { ...report([]).summary, score: '90\nevil=1' } },
    };
    await run(['x.test', '--github'], { status: 200, body }, env);
    const out = readFileSync(env.GITHUB_OUTPUT, 'utf8');
    expect(out).not.toContain('evil');
    expect(out).toBe('ai-score=71\n');
  });
});
