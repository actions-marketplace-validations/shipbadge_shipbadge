import type { NextConfig } from 'next';
import { SITE_INDEXABLE } from './lib/site';

const isDev = process.env.NODE_ENV !== 'production';

/**
 * Content-Security-Policy. The two 'unsafe-inline' entries are deliberate and documented in
 * docs/SECURITY-HEADERS.md:
 * - script-src: Next.js inlines small bootstrap and data scripts in every page, and nonces would
 *   force every page to render per request (no static prerender, so more compute on Amplify).
 * - style-src: MUI's emotion injects <style> tags at runtime.
 * There is no 'unsafe-eval' in production (React dev mode needs it, so it is added in dev only).
 */
const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ''}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  ...(isDev ? [] : ['upgrade-insecure-requests']),
].join('; ');

const securityHeaders = [
  { key: 'Content-Security-Policy', value: csp },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  {
    key: 'Permissions-Policy',
    value: 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
  ...(SITE_INDEXABLE ? [] : [{ key: 'X-Robots-Tag', value: 'noindex, nofollow' }]),
];

const nextConfig: NextConfig = {
  images: { unoptimized: true },
  poweredByHeader: false,
  // Import only the MUI modules a page uses (Next already does this for @mui/material; stated here so it stays).
  experimental: { optimizePackageImports: ['@mui/material'] },
  async headers() {
    return [
      { source: '/:path*', headers: securityHeaders },
      // A shared report is never indexed, whatever SITE_INDEXABLE says.
      { source: '/r/:path*', headers: [{ key: 'X-Robots-Tag', value: 'noindex, nofollow' }] },
    ];
  },
};

export default nextConfig;
