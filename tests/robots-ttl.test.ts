/** robots.txt cache TTL and DeploylensBot-addressed rules (re-imports the fetcher with a stubbed SSRF guard). */
import { describe, it, expect, vi } from 'vitest';
import { SCANNER_USER_AGENT } from '../lib/scanner/identity';

describe('robots.txt cache and product token', () => {
  it('refetches robots.txt after the TTL and not before', async () => {
    vi.resetModules();
    vi.useFakeTimers();
    vi.doMock('../lib/scanner/ssrf', () => ({
      SsrfBlockedError: class extends Error {},
      assertPublicHttpUrl: (raw: string) => new URL(raw),
      resolvePublicAddresses: async () => [{ address: '93.184.216.34', family: 4 }],
    }));
    const { isAllowedByRobots, ROBOTS_CACHE_TTL_MS, clearRobotsCache } =
      await import('../lib/scanner/fetcher');
    clearRobotsCache();
    let body = 'User-agent: *\nDisallow: /private\n';
    const fetchMock = vi.fn(async (_u: string, init?: RequestInit) => {
      void init;
      return new Response(body, { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);
    const url = new URL('https://ttl.test/private/x');
    expect(await isAllowedByRobots(url, SCANNER_USER_AGENT, 1000)).toBe(false);
    expect(await isAllowedByRobots(url, SCANNER_USER_AGENT, 1000)).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    // The scanner sends the DeploylensBot identity.
    expect(
      (fetchMock.mock.calls[0][1] as { headers: Record<string, string> }).headers['User-Agent'],
    ).toBe(SCANNER_USER_AGENT);

    body = 'User-agent: *\nDisallow:\n'; // site owner relaxed the rules
    vi.advanceTimersByTime(ROBOTS_CACHE_TTL_MS + 1000);
    expect(await isAllowedByRobots(url, SCANNER_USER_AGENT, 1000)).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.doUnmock('../lib/scanner/ssrf');
  });

  it('robots.txt rules addressed to DeploylensBot apply (case-insensitive)', async () => {
    vi.resetModules();
    vi.doMock('../lib/scanner/ssrf', () => ({
      SsrfBlockedError: class extends Error {},
      assertPublicHttpUrl: (raw: string) => new URL(raw),
      resolvePublicAddresses: async () => [{ address: '93.184.216.34', family: 4 }],
    }));
    const { isAllowedByRobots, clearRobotsCache } = await import('../lib/scanner/fetcher');
    clearRobotsCache();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('User-agent: deploylensbot\nDisallow: /\n', { status: 200 })),
    );
    expect(await isAllowedByRobots(new URL('https://bot.test/'), SCANNER_USER_AGENT, 1000)).toBe(
      false,
    );
    vi.unstubAllGlobals();
    vi.doUnmock('../lib/scanner/ssrf');
  });

  it('groups addressed to the old name [removed] still apply (sites that opted out stay opted out)', async () => {
    vi.resetModules();
    vi.doMock('../lib/scanner/ssrf', () => ({
      SsrfBlockedError: class extends Error {},
      assertPublicHttpUrl: (raw: string) => new URL(raw),
      resolvePublicAddresses: async () => [{ address: '93.184.216.34', family: 4 }],
    }));
    const { isAllowedByRobots, clearRobotsCache, parseRobotsRules, robotsAllows } =
      await import('../lib/scanner/fetcher');
    clearRobotsCache();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('User-agent: [removed]\nDisallow: /\n', { status: 200 })),
    );
    expect(await isAllowedByRobots(new URL('https://legacy.test/'), SCANNER_USER_AGENT, 1000)).toBe(
      false,
    );
    vi.unstubAllGlobals();
    vi.doUnmock('../lib/scanner/ssrf');

    // Both names combine; a group for either wins over `*`.
    const txt =
      'User-agent: *\nAllow: /\n\nUser-agent: [removed]\nDisallow: /old\n\nUser-agent: DeploylensBot\nDisallow: /new\n';
    const rules = parseRobotsRules(txt, SCANNER_USER_AGENT);
    expect(robotsAllows(rules, '/old/x')).toBe(false);
    expect(robotsAllows(rules, '/new/x')).toBe(false);
    expect(robotsAllows(rules, '/other')).toBe(true);
  });
});
