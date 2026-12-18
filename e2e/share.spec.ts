import { expect, test } from '@playwright/test';
import {
  collectProblems,
  E2E_SHARE_TOKEN,
  expectNoHorizontalOverflow,
  json,
  mockScan,
  shareableBody,
} from './helpers';

const SEEDED_ID = process.env.E2E_SHARE_ID!;
const NEW_ID = 'AbCdEfGhIjKlMnOpQrStUv';

test.describe('create a share link (API mocked)', () => {
  test('a result offers Create share link; clicking it shows the link and copy works', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => undefined);
    const problems = collectProblems(page);
    await mockScan(page, (route) => json(route, 200, shareableBody()));
    const shareBodies: unknown[] = [];
    await page.route('**/api/share', async (route) => {
      shareBodies.push(route.request().postDataJSON());
      await json(route, 201, {
        success: true,
        id: NEW_ID,
        path: `/r/${NEW_ID}`,
        expiresAt: '2027-01-08T12:00:00.000Z',
      });
    });

    await page.goto('/scan');
    await page.getByLabel('Website URL to scan').fill('example.com');
    await page.getByRole('button', { name: /run free quick scan/i }).click();
    const share = page.getByRole('button', { name: /create share link/i });
    await expect(share).toBeVisible();
    expect(shareBodies).toHaveLength(0); // nothing is shared before the click

    await share.click();
    const input = page.getByLabel('Share link');
    await expect(input).toHaveValue(new RegExp(`/r/${NEW_ID}$`));
    await expect(page.getByTestId('share-panel')).toContainText(/anyone with this link/i);
    expect(shareBodies).toEqual([{ shareToken: E2E_SHARE_TOKEN }]);

    const x = page.getByTestId('share-on-x');
    await expect(x).toHaveAttribute('target', '_blank');
    await expect(x).toHaveAttribute('rel', 'noopener noreferrer');
    const href = new URL((await x.getAttribute('href'))!);
    expect(`${href.origin}${href.pathname}`).toBe('https://x.com/intent/post');
    expect(href.searchParams.get('url')).toMatch(new RegExp(`/r/${NEW_ID}$`));
    expect(href.searchParams.get('text')).toMatch(/^My site scored \d+\/100 for security/);
    const xBox = (await x.boundingBox())!;
    const panel = (await page.getByTestId('share-panel').boundingBox())!;
    expect(xBox.x + xBox.width).toBeLessThanOrEqual(panel.x + panel.width + 0.5);

    await expectNoHorizontalOverflow(page);
    expect(problems).toEqual([]);
  });

  test('a result without a share token (sharing off) shows no share button', async ({ page }) => {
    await mockScan(page, (route) =>
      json(route, 200, { ...shareableBody(), shareToken: undefined }),
    );
    await page.goto('/scan');
    await page.getByLabel('Website URL to scan').fill('example.com');
    await page.getByRole('button', { name: /run free quick scan/i }).click();
    await expect(page.getByRole('button', { name: /copy AI fix prompt/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /create share link/i })).toHaveCount(0);
  });

  test('copy AI fix prompt and the two downloads work on a result', async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => undefined);
    await mockScan(page, (route) => json(route, 200, shareableBody()));
    await page.goto('/scan');
    await page.getByLabel('Website URL to scan').fill('example.com');
    await page.getByRole('button', { name: /run free quick scan/i }).click();

    await page.getByRole('button', { name: 'Copy AI fix prompt' }).click();
    await expect(page.getByRole('status').filter({ hasText: /^Copied/ })).toBeVisible();

    const [md] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /download markdown/i }).click(),
    ]);
    expect(md.suggestedFilename()).toBe('shipbadge-example.com.md');
    const [js] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /download json/i }).click(),
    ]);
    expect(js.suggestedFilename()).toBe('shipbadge-example.com.json');
  });
});

test.describe('/r/[id] (seeded through a fake Data API)', () => {
  test('renders the shared report: host, date, both scores, findings, CTA, exports', async ({
    page,
  }) => {
    const problems = collectProblems(page);
    const res = await page.goto(`/r/${SEEDED_ID}`);
    expect(res?.status()).toBe(200);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('shared-example.test');
    await expect(page.getByText(/Scanned December 9, 2026/)).toBeVisible();
    await expect(page.getByText(/Security score/).first()).toBeVisible();
    await expect(page.getByText('72/100 (C)')).toBeVisible();
    await expect(page.getByText('64/100').first()).toBeVisible();
    await expect(page.getByText('Missing Content-Security-Policy')).toBeVisible();
    // a secret finding about someone else's site shows no location and no preview, and no query strings
    await expect(page.getByText(/Location hidden in shared reports/)).toBeVisible();
    const html = await page.content();
    expect(html).not.toMatch(/app-bundle\.js|zzzz…yyyy|sessionvalue/);
    await expect(page.getByText('Shared report', { exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: /scan your own site/i }).first()).toBeVisible();
    await expect(page.getByRole('button', { name: /create share link/i })).toHaveCount(0);

    // read-only page, noindex, canonical to itself
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', /noindex/);
    await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
      'href',
      `https://shipbadge.com/r/${SEEDED_ID}`,
    );
    await expect(page.locator('meta[property="og:image"]')).toHaveAttribute(
      'content',
      new RegExp(`/r/${SEEDED_ID}/opengraph-image$`),
    );

    const [md] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /download markdown/i }).click(),
    ]);
    expect(md.suggestedFilename()).toBe('shipbadge-shared-example.test.md');
    await expect(page.getByRole('button', { name: 'Copy AI fix prompt' })).toBeVisible();

    await expectNoHorizontalOverflow(page);
    expect(problems).toEqual([]);
  });

  test('the Open Graph image is a cacheable PNG', async ({ request }) => {
    const res = await request.get(`/r/${SEEDED_ID}/opengraph-image`);
    expect(res.status()).toBe(200);
    expect(res.headers()['content-type']).toBe('image/png');
    expect(res.headers()['cache-control']).toContain('s-maxage');
  });

  test('an unknown or expired id gets the friendly page with a 404 and no index', async ({
    page,
    request,
  }) => {
    const res = await page.goto(`/r/${NEW_ID}`);
    expect(res?.status()).toBe(404);
    await expect(
      page.getByRole('heading', { level: 1, name: /expired or does not exist/i }),
    ).toBeVisible();
    await expect(page.getByRole('link', { name: /scan your own site/i })).toBeVisible();
    await expect(page.locator('meta[name="robots"]').first()).toHaveAttribute('content', /noindex/);
    expect((await request.get(`/r/${NEW_ID}/opengraph-image`)).status()).toBe(404);
    expect((await request.get('/r/not-a-valid-id')).status()).toBe(404);
  });
});

test.describe('POST /api/share against the real server', () => {
  const body = JSON.stringify({ shareToken: 'abc.def' });
  // The edge supplies the viewer address in production; without one the route refuses.
  const viewer = { 'cloudfront-viewer-address': '198.51.100.7:40000' };

  test('a text/plain post is 415 and a foreign Origin is 403', async ({ request }) => {
    const plain = await request.post('/api/share', {
      headers: { 'content-type': 'text/plain' },
      data: body,
    });
    expect(plain.status()).toBe(415);
    const foreign = await request.post('/api/share', {
      headers: { ...viewer, 'content-type': 'application/json', origin: 'https://evil.example' },
      data: body,
    });
    expect(foreign.status()).toBe(403);
    const ok = await request.post('/api/share', {
      headers: { ...viewer, 'content-type': 'application/json' },
      data: body,
    });
    expect(ok.status()).toBe(400); // JSON from this origin reaches the token check
  });

  test('a forged report body is refused', async ({ request }) => {
    const res = await request.post('/api/share', {
      headers: { ...viewer, 'content-type': 'application/json' },
      data: { report: { summary: { score: 100 }, findings: [] } },
    });
    expect(res.status()).toBe(400);
    expect((await res.json()).code).toBe('INVALID_SHARE');
  });
});
