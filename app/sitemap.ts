import type { MetadataRoute } from 'next';
import { SITE_URL } from '@/lib/site';

const PATHS = [
  '/',
  '/scan',
  '/docs',
  '/about',
  '/methodology',
  '/bot',
  '/acceptable-use',
  '/terms',
  '/privacy',
  '/disclaimer',
];

/** The sitemap is built with the site, so the build time is when every page last changed. */
const BUILT_AT = new Date();

export default function sitemap(): MetadataRoute.Sitemap {
  return PATHS.map((path) => ({
    url: `${SITE_URL}${path === '/' ? '' : path}`,
    lastModified: BUILT_AT,
  }));
}
