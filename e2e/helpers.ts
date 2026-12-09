import { expect, type Page, type Route } from '@playwright/test';
import { buildMockScanReport } from '../lib/ui/mockScanReport';

export const PAGES = [
  '/',
  '/scan',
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
