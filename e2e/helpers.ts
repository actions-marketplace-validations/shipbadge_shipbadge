import { createHmac, randomBytes } from 'node:crypto';
import { expect, type Page, type Route } from '@playwright/test';
import { buildMockScanReport } from '../lib/ui/mockScanReport';

export const PAGES = [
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
] as const;

/** Collects console errors, warnings and uncaught page errors (hydration problems land here). */
export function collectProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' || msg.type() === 'warning') {
      problems.push(`console.${msg.type()}: ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => problems.push(`pageerror: ${err.message}`));
  return problems;
}

export const okBody = (url = 'https://example.com/') => ({
  success: true,
  report: buildMockScanReport(url),
});

export function json(
  route: Route,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    headers,
    body: JSON.stringify(body),
  });
}

/** Answer every POST /api/scan with `handler`, and record the request bodies. */
export async function mockScan(page: Page, handler: (route: Route) => Promise<void> | void) {
  const bodies: unknown[] = [];
  await page.route('**/api/scan', async (route) => {
    bodies.push(route.request().postDataJSON());
    await handler(route);
  });
  return bodies;
}

export async function expectNoHorizontalOverflow(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth, 'page is wider than the viewport').toBeLessThanOrEqual(clientWidth);
}

/** Same key the e2e server gets (generated in playwright.config.ts, passed through the environment). */
const e2eBadgeKey = () => process.env.E2E_BADGE_KEY!;

/** Mint a badge token the same way the server does: b64url(JSON).b64url(HMAC-SHA256[0..16]). */
export function mintE2eBadgeToken(host: string, s: number, a: number, ttlSec = 30 * 86400): string {
  const payload = Buffer.from(
    JSON.stringify({ h: host, s, a, exp: Math.floor(Date.now() / 1000) + ttlSec }),
  ).toString('base64url');
  const sig = createHmac('sha256', e2eBadgeKey()).update(payload).digest().subarray(0, 16);
  return `${payload}.${sig.toString('base64url')}`;
}

/** A scan response for a site that earned the badge (both scores at least 80). */
export function badgeBody(url = 'https://my-app.dev/') {
  const report = buildMockScanReport(url);
  report.summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, score: 97 };
  report.findings = [];
  report.aiReadiness = { ...report.aiReadiness!, score: 92 };
  const token = mintE2eBadgeToken(new URL(url).hostname, 97, 92);
  return {
    token,
    body: { success: true, report, badge: { token, expiresAt: '2027-01-01T00:00:00.000Z' } },
  };
}

/** A scan response that carries a share token, as a server with SHARE_HMAC_KEY set would send. */
export const E2E_SHARE_TOKEN = `${randomBytes(18).toString('base64url')}.${randomBytes(12).toString('base64url')}`;

export function shareableBody(url = 'https://example.com/') {
  return { ...okBody(url), shareToken: E2E_SHARE_TOKEN };
}
