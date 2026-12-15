import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { SITE_URL } from '@/lib/site';
import { webApplicationJsonLd, webPageJsonLd } from '@/lib/ui/jsonld';
import RootLayout from '@/app/layout';
import ScanPage from '@/app/scan/page';
import BotPage from '@/app/bot/page';
import TermsPage from '@/app/terms/page';
import PrivacyPage from '@/app/privacy/page';
import DisclaimerPage from '@/app/disclaimer/page';
import AcceptableUsePage from '@/app/acceptable-use/page';
import HomePage from '@/app/page';

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/',
  useSearchParams: () => new URLSearchParams(),
}));

function ldBlocks(html: string): Array<Record<string, unknown>> {
  return [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) =>
    JSON.parse(m[1]),
  );
}

describe('structured data', () => {
  it('WebApplication is free, a security application and accessible for free', () => {
    expect(webApplicationJsonLd()).toMatchObject({
      '@type': 'WebApplication',
      applicationCategory: 'SecurityApplication',
      isAccessibleForFree: true,
      offers: { price: '0', priceCurrency: 'USD' },
    });
  });

  it('WebApplication links every official profile and names the publisher', () => {
    const app = webApplicationJsonLd();
    expect(app.sameAs).toEqual([
      'https://x.com/shipbadge',
      'https://github.com/shipbadge/shipbadge',
      'https://www.npmjs.com/package/shipbadge',
      'https://github.com/marketplace/actions/shipbadge-scan',
    ]);
    expect(app.image).toBe(`${SITE_URL}/og.png`);
    expect(app.publisher).toMatchObject({
      '@type': 'Organization',
      name: 'Shipbadge',
      url: SITE_URL,
      logo: `${SITE_URL}/icon.svg`,
    });
  });

  it('the home page keeps WebApplication and FAQPage only', () => {
    const types = ldBlocks(renderToStaticMarkup(createElement(HomePage))).map((b) => b['@type']);
    expect(types).toEqual(['WebApplication', 'FAQPage']);
  });

  it.each([
    ['/scan', ScanPage],
    ['/bot', BotPage],
    ['/acceptable-use', AcceptableUsePage],
    ['/terms', TermsPage],
    ['/privacy', PrivacyPage],
    ['/disclaimer', DisclaimerPage],
  ] as const)('%s has valid WebPage and BreadcrumbList JSON-LD', (path, Page) => {
    const html = renderToStaticMarkup(createElement(Page));
    const blocks = ldBlocks(html);
    expect(blocks).toHaveLength(1);
    const graph = blocks[0]['@graph'] as Array<Record<string, unknown>>;
    expect(graph.map((n) => n['@type'])).toEqual(['WebPage', 'BreadcrumbList']);
    expect(graph[0].url).toBe(`${SITE_URL}${path}`);
    const crumbs = graph[1].itemListElement as Array<{ position: number; item: string }>;
    expect(crumbs.map((c) => c.item)).toEqual([SITE_URL, `${SITE_URL}${path}`]);
  });

  it('webPageJsonLd carries the name and description', () => {
    const g = webPageJsonLd({ path: '/x', name: 'X', description: 'd' })['@graph'];
    expect(g[0]).toMatchObject({ name: 'X', description: 'd' });
  });

  it('the root layout links the LLM summary and the OpenAPI spec in <head>', () => {
    const html = renderToStaticMarkup(
      createElement(RootLayout, null, createElement('p', null, 'x')),
    );
    expect(html).toContain(
      '<link rel="alternate" type="text/plain" title="LLM-friendly summary" href="/llms.txt"/>',
    );
    expect(html).toContain(
      '<link rel="describedby" type="application/vnd.oai.openapi+json" href="/openapi.json"/>',
    );
  });
});
