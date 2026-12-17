import type { Metadata } from 'next';
import { SITE_INDEXABLE, SITE_URL, X_HANDLE } from '@/lib/site';
import { BRAND } from '@/lib/ui/siteConfig';

/** Open Graph image, rendered at build time by app/og.png/route.tsx. */
export const OG_IMAGE_PATH = '/og.png';

/** Alt text for the Open Graph image: what it shows, and that the numbers are a made-up example. */
export const OG_IMAGE_ALT = `${BRAND.name}: ${BRAND.tagline}. Preview of a security score, an AI-ready score and the agent-ready badge, with example numbers.`;

/** Robots directive for every page: noindex until SITE_INDEXABLE=true at build time. */
export const ROBOTS_META: NonNullable<Metadata['robots']> = SITE_INDEXABLE
  ? { index: true, follow: true }
  : { index: false, follow: false };

/** Metadata for one page: title, description, canonical URL, Open Graph and Twitter cards. */
export function pageMetadata(opts: {
  title?: string;
  description: string;
  path: string;
}): Metadata {
  const url = `${SITE_URL}${opts.path}`;
  const fullTitle = opts.title
    ? `${opts.title} · ${BRAND.name}`
    : `${BRAND.name}: ${BRAND.tagline}`;
  const image = {
    url: OG_IMAGE_PATH,
    width: 1200,
    height: 630,
    alt: OG_IMAGE_ALT,
  };
  return {
    title: opts.title ?? { absolute: fullTitle },
    description: opts.description,
    alternates: { canonical: url },
    openGraph: {
      type: 'website',
      siteName: BRAND.name,
      title: fullTitle,
      description: opts.description,
      url,
      images: [image],
    },
    twitter: {
      card: 'summary_large_image',
      site: X_HANDLE,
      creator: X_HANDLE,
      title: fullTitle,
      description: opts.description,
      images: [{ url: OG_IMAGE_PATH, alt: OG_IMAGE_ALT }],
    },
  };
}
