// @vitest-environment jsdom
import { renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const ok = (n: number) =>
  new Response(JSON.stringify({ pricing: { freeQuick: { dailyScansPerIp: n } } }), { status: 200 });

describe('useFreeScansLabel', () => {
  beforeEach(() => vi.resetModules());
  afterEach(() => vi.unstubAllGlobals());

  it('retries on a later mount after a failed or non-ok lookup', async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new Error('aborted'))
      .mockResolvedValueOnce(new Response('nope', { status: 500 }))
      .mockResolvedValueOnce(ok(7));
    vi.stubGlobal('fetch', fetchMock);
    const { useFreeScansLabel } = await import('@/lib/ui/useFreeScansLabel');
    const { freeScansLabel } = await import('@/lib/limits');

    const first = renderHook(() => useFreeScansLabel());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    first.unmount();
    const second = renderHook(() => useFreeScansLabel());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    second.unmount();
    const third = renderHook(() => useFreeScansLabel());
    await waitFor(() => expect(third.result.current).toBe(freeScansLabel(7)));
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
