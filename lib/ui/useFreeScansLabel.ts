import { useEffect, useState } from 'react';
import { freeScansLabel } from '@/lib/limits';
import { FREE_SCANS_LABEL } from '@/lib/ui/siteConfig';

/** Looked up once per page load; every component then shares the answer. */
let liveLabel: string | null = null;
/** Reset on failure (see fetchLiveLabel) so a later mount retries. */
let pending: Promise<string | null> | null = null;

function fetchLiveLabel(): Promise<string | null> {
  pending ??= (async () => {
    try {
      const res = await fetch('/api/capabilities', { headers: { accept: 'application/json' } });
      if (!res.ok) {
        pending = null;
        return null;
      }
      const n: unknown = (await res.json())?.pricing?.freeQuick?.dailyScansPerIp;
      return typeof n === 'number' && Number.isInteger(n) && n >= 1 ? freeScansLabel(n) : null;
    } catch {
      pending = null;
      return null;
    }
  })();
  return pending;
}

/**
 * "N free scans a day" from the service's live SCAN_DAILY_LIMIT. The first paint (and any failed
 * lookup) shows the default, so the page never waits on the request.
 */
export function useFreeScansLabel(): string {
  const [label, setLabel] = useState(liveLabel ?? FREE_SCANS_LABEL);
  useEffect(() => {
    if (liveLabel) return;
    let active = true;
    void fetchLiveLabel().then((l) => {
      if (!l) return;
      liveLabel = l;
      if (active) setLabel(l);
    });
    return () => {
      active = false;
    };
  }, []);
  return label;
}
