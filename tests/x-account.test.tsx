import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { X_HANDLE, X_URL } from '@/lib/site';
import { pageMetadata } from '@/lib/seo';
import { webApplicationJsonLd } from '@/lib/ui/jsonld';
import { SiteFooter } from '@/components/SiteFooter';

describe('X account', () => {
  it('constants point at the brand account', () => {
    expect(X_HANDLE).toBe('@shipbadge');
    expect(X_URL).toBe('https://x.com/shipbadge');
  });

  it('sets twitter site and creator in page metadata', () => {
    const m = pageMetadata({ description: 'd', path: '/' });
    expect(m.twitter).toMatchObject({
      card: 'summary_large_image',
      site: X_HANDLE,
      creator: X_HANDLE,
    });
  });

  it('footer links to X with rel me, a new tab and an accessible label', () => {
    const html = renderToStaticMarkup(createElement(SiteFooter));
    expect(html).toContain(`href="${X_URL}"`);
    expect(html).toContain('rel="me noopener"');
    expect(html).toContain('target="_blank"');
    expect(html).toContain('aria-label="Shipbadge on X (@shipbadge)"');
  });

  it('structured data lists X in sameAs', () => {
    expect(webApplicationJsonLd().sameAs).toContain(X_URL);
  });
});
