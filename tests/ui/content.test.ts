import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { createElement } from 'react';
import { FAQ_ITEMS, LANDING_META_DESCRIPTION, SCAN_META_DESCRIPTION } from '@/lib/ui/content';
import { faqJsonLd, jsonLdString, webApplicationJsonLd } from '@/lib/ui/jsonld';
import { JsonLd } from '@/components/JsonLd';

/** The JSON-LD blocks as they appear in the HTML the landing page emits. */
function blocksFromHtml(html: string): Array<Record<string, unknown>> {
  return [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) =>
    JSON.parse(m[1]),
  );
}

describe('landing FAQ and its FAQPage JSON-LD', () => {
  it('are identical, question by question and byte for byte', () => {
    const html = renderToStaticMarkup(createElement(JsonLd, { data: faqJsonLd() }));
    const faq = blocksFromHtml(html).find((d) => d['@type'] === 'FAQPage') as {
      mainEntity: { name: string; acceptedAnswer: { text: string } }[];
    };
    expect(faq).toBeDefined();
    expect(
      faq.mainEntity.map((q) => ({ question: q.name, answer: q.acceptedAnswer.text })),
    ).toEqual(FAQ_ITEMS.map((f) => ({ question: f.question, answer: f.answer })));
  });

  it('the home page renders the FAQ list and the JSON-LD from the same source', () => {
    const page = readFileSync(resolve(process.cwd(), 'app/page.tsx'), 'utf8');
    expect(page).toContain('faqJsonLd()');
    const section = readFileSync(resolve(process.cwd(), 'components/landing/Faq.tsx'), 'utf8');
    expect(section).toContain('FAQ_ITEMS.map');
  });

  it('escapes < so data can never close the script tag', () => {
    expect(jsonLdString({ a: '</script><b>' })).not.toContain('<');
  });
});

describe('WebApplication JSON-LD', () => {
  it('describes a free app with no price', () => {
    const app = webApplicationJsonLd();
    expect(app['@type']).toBe('WebApplication');
    expect(app.offers).toEqual({ '@type': 'Offer', price: '0', priceCurrency: 'USD' });
  });
});

describe('Agent exposure on the landing page', () => {
  it('has the FAQ entry and the section is on the home page and in the nav anchors', () => {
    expect(FAQ_ITEMS.map((f) => f.question)).toContain('What is the AI-ready score?');
    const page = readFileSync(resolve(process.cwd(), 'app/page.tsx'), 'utf8');
    expect(page).toContain('<AgentExposureSection />');
    const cfg = readFileSync(resolve(process.cwd(), 'lib/ui/siteConfig.ts'), 'utf8');
    expect(cfg).toContain("to: 'agent-exposure'");
  });
});

describe('copy hygiene', () => {
  it('has no pricing, crypto or other-brand wording in the FAQ or meta text', () => {
    const text = [
      ...FAQ_ITEMS.flatMap((f) => [f.question, f.answer]),
      LANDING_META_DESCRIPTION,
      SCAN_META_DESCRIPTION,
    ].join('\n');
    expect(text).not.toMatch(/token sale|airdrop|coming soon|mailto:|x\.com\/|t\.me\//i);
    expect(text).not.toMatch(/\$\d/);
    expect(LANDING_META_DESCRIPTION).toMatch(/Free quick scans/);
    // Google shows about 155 to 160 characters of a description.
    expect(LANDING_META_DESCRIPTION.length).toBeLessThanOrEqual(160);
  });

  it('names the bot ShipbadgeBot and keeps the opt-out and scope claims', () => {
    const safety = FAQ_ITEMS[0].answer;
    expect(safety).toMatch(/GET requests/);
    expect(safety).toMatch(/robots\.txt first and stops/);
    expect(safety).toMatch(/do not follow per-path robots rules/);
    expect(safety).toMatch(/User-agent: ShipbadgeBot group with Disallow: \//);
  });
});
