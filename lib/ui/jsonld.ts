import { SITE_URL } from '@/lib/site';
import { BRAND } from '@/lib/ui/siteConfig';
import { FAQ_ITEMS, LANDING_META_DESCRIPTION } from '@/lib/ui/content';

/** schema.org FAQPage built from the very list the landing page renders, so they cannot differ. */
export function faqJsonLd() {
  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: FAQ_ITEMS.map((f) => ({
      '@type': 'Question',
      name: f.question,
      acceptedAnswer: { '@type': 'Answer', text: f.answer },
    })),
  };
}

/** schema.org WebApplication for the scanner. Free, so the offer price is 0. */
export function webApplicationJsonLd() {
  return {
    '@context': 'https://schema.org',
    '@type': 'WebApplication',
    name: BRAND.name,
    url: SITE_URL,
    description: LANDING_META_DESCRIPTION,
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Any',
    browserRequirements: 'Requires JavaScript',
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
  };
}

/** Serialize for an inline script tag: `<` is escaped so the data can never close the tag. */
export function jsonLdString(data: unknown): string {
  return JSON.stringify(data).replace(/</g, '\\u003c');
}
