import type { MetadataRoute } from 'next';
import { SITE_URL } from '@/lib/site';

// Allow all crawlers. While the site is not indexable (SITE_INDEXABLE unset) pages carry
// `noindex`, which crawlers can only see if they are allowed to fetch the page.
export default function robots(): MetadataRoute.Robots {
  return {
    rules: [{ userAgent: '*', allow: '/' }],
    sitemap: `${SITE_URL}/sitemap.xml`,
  };
}
