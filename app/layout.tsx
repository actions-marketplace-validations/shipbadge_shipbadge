import type { Metadata, Viewport } from 'next';
import type { ReactNode } from 'react';
import { AppRouterCacheProvider } from '@mui/material-nextjs/v16-appRouter';
import { SITE_URL } from '@/lib/site';
import { ROBOTS_META, pageMetadata } from '@/lib/seo';
import { LANDING_META_DESCRIPTION } from '@/lib/ui/content';
import { BRAND } from '@/lib/ui/siteConfig';
import { SiteLayout } from '@/components/SiteLayout';
import ThemeRegistry from './ThemeRegistry';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  applicationName: BRAND.name,
  ...pageMetadata({ description: LANDING_META_DESCRIPTION, path: '/' }),
  title: { default: `${BRAND.name}: ${BRAND.tagline}`, template: `%s · ${BRAND.name}` },
  robots: ROBOTS_META,
};

export const viewport: Viewport = { themeColor: '#070b12', colorScheme: 'dark' };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <link rel="alternate" type="text/plain" title="LLM-friendly summary" href="/llms.txt" />
        <link rel="describedby" type="application/vnd.oai.openapi+json" href="/openapi.json" />
      </head>
      <body>
        <AppRouterCacheProvider>
          <ThemeRegistry>
            <SiteLayout>{children}</SiteLayout>
          </ThemeRegistry>
        </AppRouterCacheProvider>
      </body>
    </html>
  );
}
