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

export default function sitemap(): MetadataRoute.Sitemap {
  return PATHS.map((path) => ({ url: `${SITE_URL}${path === '/' ? '' : path}` }));
}
