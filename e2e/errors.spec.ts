import { expect, test, type Page } from '@playwright/test';
import { collectProblems, json, mockScan, okBody } from './helpers';

async function run(page: Page, url = 'my-app.dev') {
  await page.goto('/scan');
  await page.getByLabel('Website URL to scan').fill(url);
  await page.getByRole('button', { name: /Run free quick scan/ }).click();
}

const alert = (page: Page) => page.getByRole('alert').filter({ hasText: /./ }).last();

test.describe('scan error states', () => {
  test('daily limit: try again tomorrow, with the time until reset', async ({ page }) => {
    const problems = collectProblems(page);
    await mockScan(page, (route) =>
      json(
        route,
        429,
        { success: false, error: 'x', code: 'RATE_LIMITED' },
        { 'Retry-After': '16023' },
      ),
    );
    await run(page);
    await expect(alert(page)).toContainText('Free scan limit reached. Try again tomorrow.');
    await expect(alert(page)).toContainText('Your limit resets in about 4h 27m');
    expect(problems.filter((p) => !p.includes('429'))).toEqual([]);
  });

  test('burst limit: wait a few seconds, different wording', async ({ page }) => {
    await mockScan(page, (route) =>
      json(
        route,
        429,
        { success: false, error: 'x', code: 'RATE_LIMITED_BURST' },
        { 'Retry-After': '10' },
      ),
    );
    await run(page);
    await expect(alert(page)).toContainText('Wait a few seconds');
    await expect(alert(page)).not.toContainText('tomorrow');
    await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
  });

  test('scanner busy (503 + Retry-After)', async ({ page }) => {
    await mockScan(page, (route) =>
      json(
        route,
        503,
        { success: false, error: 'x', code: 'SCANNER_BUSY' },
        { 'Retry-After': '5' },
      ),
    );
    await run(page);
    await expect(alert(page)).toContainText('scanner is busy');
    await expect(alert(page)).toContainText('Retry in about 5s');
  });

  test('the managed firewall\'s HTML 403 reads as "This address can\'t be scanned."', async ({
    page,
  }) => {
    await mockScan(page, (route) =>
      route.fulfill({
        status: 403,
        contentType: 'text/html',
        body: '<html><body><h1>403 ERROR</h1><p>The request could not be satisfied.</p></body></html>',
      }),
    );
    await run(page, 'http://169.254.169.254/latest/meta-data');
    await expect(alert(page)).toContainText("This address can't be scanned.");
  });

  for (const [status, code, text] of [
    [400, 'SSRF_BLOCKED', "can't be scanned"],
    [400, 'DNS_NOT_FOUND', "couldn't find that domain"],
    [400, 'INVALID_URL', 'Enter a website address'],
    [403, 'TARGET_DENYLISTED', 'asked not to be scanned'],
    [413, 'PAYLOAD_TOO_LARGE', 'too large'],
    [504, 'TARGET_TIMEOUT', 'took too long'],
  ] as const) {
    test(`${code} shows a friendly message`, async ({ page }) => {
      await mockScan(page, (route) =>
        json(route, status, { success: false, error: 'raw server text', code }),
      );
      await run(page);
      await expect(alert(page)).toContainText(text);
      await expect(page.locator('body')).not.toContainText('raw server text');
    });
  }

  test('a network failure is reported', async ({ page }) => {
    await mockScan(page, (route) => route.abort('failed'));
    await run(page);
    await expect(alert(page)).toContainText('Could not reach the scanner');
  });

  test('a cached result shows when it was made', async ({ page }) => {
    await mockScan(page, (route) =>
      json(route, 200, {
        ...okBody('https://my-app.dev/'),
        cached: true,
        cachedAt: new Date(Date.now() - 4 * 60_000).toISOString(),
      }),
    );
    await run(page);
    await expect(page.getByTestId('cached-note')).toContainText(
      /Cached result from [34] minutes? ago/,
    );
  });

  test('?url= only pre-fills the box and never scans', async ({ page }) => {
    const bodies = await mockScan(page, (route) => json(route, 200, okBody()));
    await page.goto('/scan?url=https%3A%2F%2Fvictim.example%2F&autorun=1&scan=1');
    await expect(page.getByLabel('Website URL to scan')).toHaveValue('https://victim.example/');
    await page.waitForTimeout(500);
    expect(bodies).toHaveLength(0);
    await expect(page.getByRole('button', { name: /Run free quick scan/ })).toBeEnabled();
  });

  test('?demo=1 shows the sample report without scanning', async ({ page }) => {
    const bodies = await mockScan(page, (route) => json(route, 200, okBody()));
    await page.goto('/scan?demo=1');
    await expect(page.getByText('Sample report', { exact: true })).toBeVisible();
    // Its findings are made up, so it offers no fix prompt (the exports stay).
    await expect(page.getByRole('button', { name: 'Copy JSON' })).toBeVisible();
    await expect(page.getByRole('button', { name: /copy AI fix prompt/i })).toHaveCount(0);
    expect(bodies).toHaveLength(0);
  });
});
