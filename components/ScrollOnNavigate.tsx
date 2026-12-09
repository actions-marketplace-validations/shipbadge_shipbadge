'use client';

import { useEffect } from 'react';
import { usePathname } from 'next/navigation';

/** Element id from a URL hash. Malformed escapes like `#50%off` fall back to the raw text. */
function hashTargetId(hash: string): string {
  const raw = hash.slice(1);
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Client-side navigations keep the old scroll position and ignore #hash targets. Scroll to the named
 * section when there is a hash, otherwise start at the top. `window` and `document` are only touched
 * inside the effect, never during render.
 */
export function ScrollOnNavigate(): null {
  const pathname = usePathname();
  useEffect(() => {
    const hash = window.location.hash;
    const target = hash ? document.getElementById(hashTargetId(hash)) : null;
    if (target) {
      target.scrollIntoView?.({ block: 'start' });
    } else if (!hash) {
      window.scrollTo(0, 0);
    }
  }, [pathname]);
  return null;
}
