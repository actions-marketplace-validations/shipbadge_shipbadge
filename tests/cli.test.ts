/** The CLI with a mocked fetch: arguments, output, exit codes and the GitHub summary. */
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
// @ts-expect-error plain ESM without type declarations
import { main, parseArgs, formatMarkdown, failingFindings } from '../packages/cli/src/cli.mjs';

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
  }).then((code: number) => ({ code, out: out.join('\n'), err: err.join('\n'), calls }));
}

describe('arguments', () => {
  it('parses flags in both forms', () => {
    expect(parseArgs(['x.test', '--json', '--fail-on=low', '--api', 'http://h:1/'])).toMatchObject({
      url: 'x.test',
      json: true,
      failOn: 'low',
      api: 'http://h:1',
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
