import { describe, it, expect, vi, afterEach } from 'vitest';

vi.mock('../lib/scanner/ssrf', () => {
  class SsrfBlockedError extends Error {}
  return {
    SsrfBlockedError,
    validateScanTarget: async (raw: string) => new URL(raw),
    assertPublicHttpUrl: (raw: string) => new URL(raw),
    resolvePublicAddresses: async () => [{ address: '93.184.216.34', family: 4 }],
  };
});

import {
  readLimitedBody,
  safeFetch,
  isAllowedByRobots,
  ROBOTS_MAX_BYTES,
} from '../lib/scanner/fetcher';

/** A body stream that counts how many bytes were pulled and whether it was cancelled. */
function countingStream(totalBytes: number, chunkSize = 1024) {
  const state = { pulled: 0, cancelled: false, closed: false };
  let sent = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (sent >= totalBytes) {
        state.closed = true;
        controller.close();
        return;
      }
      const n = Math.min(chunkSize, totalBytes - sent);
      sent += n;
      state.pulled += n;
      controller.enqueue(new Uint8Array(n).fill(97));
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { stream, state };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('readLimitedBody', () => {
  it('stops at the cap and cancels the stream', async () => {
    const { stream, state } = countingStream(10_000_000);
    const buf = await readLimitedBody(new Response(stream), 5000);
    expect(buf.length).toBe(5000);
    expect(state.cancelled).toBe(true);
    expect(state.pulled).toBeLessThan(5000 + 64 * 1024); // never drained the 10 MB
  });

  it('truncates a chunk that crosses the cap exactly', async () => {
    const { stream, state } = countingStream(4096, 4096);
    const buf = await readLimitedBody(new Response(stream), 1000);
    expect(buf.length).toBe(1000);
    expect(state.cancelled).toBe(true);
  });

  it('does not cancel when the body ends under the cap', async () => {
    const { stream, state } = countingStream(2000);
    const buf = await readLimitedBody(new Response(stream), 5000);
    expect(buf.length).toBe(2000);
    expect(state.closed).toBe(true);
    expect(state.cancelled).toBe(false);
  });

  it('surfaces the original error if reading fails midway', async () => {
    let n = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (n++ === 0) controller.enqueue(new Uint8Array(10));
        else controller.error(new Error('socket reset'));
      },
    });
    // Cleanup in `finally` must not mask the original error.
    await expect(readLimitedBody(new Response(stream), 5000)).rejects.toThrow('socket reset');
  });

  it('handles a response with no body', async () => {
    const buf = await readLimitedBody(new Response(null, { status: 204 }), 100);
    expect(buf.length).toBe(0);
  });
});

describe('safeFetch', () => {
  it('caps the body and releases the connection', async () => {
    const { stream, state } = countingStream(5_000_000);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(stream, { status: 200 })),
    );
    const res = await safeFetch('https://t.test/big.js', {
      timeoutMs: 5000,
      maxBytes: 2048,
      maxRedirects: 1,
      userAgent: 'ua',
    });
    expect(res.bodyText.length).toBe(2048);
    expect(state.cancelled).toBe(true);
  });

  /** fetch stub that never answers until its signal aborts (a hung TCP connect). */
  const hangingFetch = () =>
    vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal!.reason), {
            once: true,
          });
        }),
    );

  it('reports each hop to onResponse: false for a followed redirect, true for the final response', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) =>
        url.startsWith('http://')
          ? new Response(null, { status: 301, headers: { location: 'https://hop.test/' } })
          : new Response('ok', { status: 200 }),
      ),
    );
    const seen: boolean[] = [];
    const res = await safeFetch('http://hop.test/', {
      timeoutMs: 5000,
      maxBytes: 100,
      maxRedirects: 2,
      userAgent: 'ua',
      onResponse: (f) => seen.push(f),
    });
    expect(res.url).toBe('https://hop.test/');
    expect(seen).toEqual([false, true]);
  });

  it('times out as a TimeoutError (classified as timeout), with one deadline for all hops', async () => {
    vi.stubGlobal('fetch', hangingFetch());
    const t = Date.now();
    await expect(
      safeFetch('https://slow.test/', {
        timeoutMs: 80,
        maxBytes: 100,
        maxRedirects: 1,
        userAgent: 'ua',
      }),
    ).rejects.toMatchObject({
      name: 'TimeoutError',
    });
    expect(Date.now() - t).toBeLessThan(1000);
  });

  it('stops when the caller aborts', async () => {
    vi.stubGlobal('fetch', hangingFetch());
    const ctrl = new AbortController();
    const p = safeFetch('https://slow.test/', {
      timeoutMs: 10_000,
      maxBytes: 100,
      maxRedirects: 1,
      userAgent: 'ua',
      signal: ctrl.signal,
    });
    ctrl.abort(new Error('scan already has its answer'));
    await expect(p).rejects.toThrow('scan already has its answer');
  });
});

describe('isAllowedByRobots time limit', () => {
  it('fails open within its (short) time limit when robots.txt hangs, and does not cache that', async () => {
    const fetchMock = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal!.reason), {
            once: true,
          });
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const t = Date.now();
    expect(
      await isAllowedByRobots(new URL('https://robots-hang.test/'), 'DeploylensBot/1.0', 100),
    ).toBe(true);
    expect(Date.now() - t).toBeLessThan(1000);
    await isAllowedByRobots(new URL('https://robots-hang.test/'), 'DeploylensBot/1.0', 50);
    expect(fetchMock).toHaveBeenCalledTimes(2); // a timeout is not a definitive answer
  });

  it('follows a robots.txt redirect (http -> https) and caches the answer per origin', async () => {
    const fetchMock = vi.fn(async (url: string) =>
      url.startsWith('http://')
        ? new Response(null, {
            status: 301,
            headers: { location: 'https://robots-redirect.test/robots.txt' },
          })
        : new Response('User-agent: *\nDisallow: /admin\n', { status: 200 }),
    );
    vi.stubGlobal('fetch', fetchMock);
    const ua = 'DeploylensBot/1.0';
    expect(await isAllowedByRobots(new URL('http://robots-redirect.test/admin/x'), ua, 1000)).toBe(
      false,
    );
    expect(await isAllowedByRobots(new URL('http://robots-redirect.test/'), ua, 1000)).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2); // one redirect hop + robots.txt, then cached
  });
});

describe('isAllowedByRobots download cap', () => {
  it('reads at most ~32 KB of robots.txt and cancels the rest', async () => {
    const { stream, state } = countingStream(5_000_000);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(stream, { status: 200 })),
    );
    const allowed = await isAllowedByRobots(
      new URL('https://robots-big.test/page'),
      'DeploylensBot/1.0',
      5000,
    );
    expect(allowed).toBe(true);
    expect(state.cancelled).toBe(true);
    expect(state.pulled).toBeLessThan(ROBOTS_MAX_BYTES + 64 * 1024);
  });

  it('still honours a Disallow inside the first 32 KB', async () => {
    const body = 'User-agent: *\nDisallow: /private\n' + '#'.repeat(100_000);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(body, { status: 200 })),
    );
    const ua = 'DeploylensBot/1.0';
    expect(await isAllowedByRobots(new URL('https://robots-rules.test/private/x'), ua, 5000)).toBe(
      false,
    );
    expect(await isAllowedByRobots(new URL('https://robots-rules2.test/public'), ua, 5000)).toBe(
      true,
    );
  });

  it('ignores a Disallow that only appears after the cap', async () => {
    const body = '#'.repeat(ROBOTS_MAX_BYTES + 5000) + '\nUser-agent: *\nDisallow: /\n';
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(body, { status: 200 })),
    );
    expect(
      await isAllowedByRobots(new URL('https://robots-late.test/'), 'DeploylensBot/1.0', 5000),
    ).toBe(true);
  });

  it('cancels the unread body of a non-OK robots response', async () => {
    const { stream, state } = countingStream(100_000);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(stream, { status: 404 })),
    );
    expect(
      await isAllowedByRobots(new URL('https://robots-404.test/'), 'DeploylensBot/1.0', 5000),
    ).toBe(true);
    expect(state.cancelled).toBe(true);
  });

  it('fails open when the fetch throws', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('network down');
      }),
    );
    expect(
      await isAllowedByRobots(new URL('https://robots-err.test/'), 'DeploylensBot/1.0', 5000),
    ).toBe(true);
  });
});
