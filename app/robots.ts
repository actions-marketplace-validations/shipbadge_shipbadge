import type { MetadataRoute } from 'next';
import { SITE_URL } from '@/lib/site';

/** AI crawlers and agents that are explicitly welcome to read the public pages and docs. */
export const AI_USER_AGENTS = [
  'GPTBot',
  'OAI-SearchBot',
  'ChatGPT-User',
  'ClaudeBot',
  'Claude-User',
  'Claude-SearchBot',
  'PerplexityBot',
  'Perplexity-User',
  'Google-Extended',
  'Applebot-Extended',
  'CCBot',
  'Bytespider',
];

// Allow all crawlers on the pages and the machine-readable docs, but keep them off the API: a
// crawler has no reason to POST a scan. A group that names a crawler replaces the `*` group for
// it, so every group repeats the same paths. While the site is not indexable (SITE_INDEXABLE
// unset) pages carry `noindex`, which crawlers can only see if they may fetch the page, so this
// file says Allow and the noindex meta and X-Robots-Tag header do the blocking.
const ALLOW = ['/', '/openapi.json', '/llms.txt', '/llms-full.txt'];

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      { userAgent: '*', allow: ALLOW, disallow: '/api/' },
      { userAgent: AI_USER_AGENTS, allow: ALLOW, disallow: '/api/' },
    ],
    sitemap: `${SITE_URL}/sitemap.xml`,
  };
}
