import { expect, test } from '@playwright/test';
import { collectProblems, expectNoHorizontalOverflow, json, mockScan, okBody } from './helpers';

test.describe('example chips', () => {
  test('all five wrap inside the screen, with shipbadge.com first as the passing example', async ({
    page,
  }) => {
    await page.goto('/');
    const row = page.getByTestId('example-targets');
    const chips = row.getByRole('button');
    await expect(chips).toHaveCount(5);
    await expect(chips.first()).toHaveAccessibleName('Scan example shipbadge.com (Passing)');
    const vw = page.viewportSize()!.width;
    for (let i = 0; i < 5; i++) {
      const r = (await chips.nth(i).boundingBox())!;
      expect(r.x).toBeGreaterThanOrEqual(0);
      expect(r.x + r.width).toBeLessThanOrEqual(vw + 0.5);
      expect(r.height).toBeGreaterThanOrEqual(43.5);
    }
    await expectNoHorizontalOverflow(page);
  });
});

test.describe('landing to result', () => {
  test('example chip hands off to /scan, scans once and shows the result', async ({ page }) => {
    const problems = collectProblems(page);
    const bodies = await mockScan(page, async (route) => {
      await new Promise((r) => setTimeout(r, 300));
      await json(route, 200, okBody('https://expired.badssl.com/'));
    });

    await page.goto('/');
    await expect(
      page.getByRole('heading', { level: 1, name: /Catch what your AI-built app leaks/ }),
    ).toBeVisible();
    await expect(page.getByText('10 free scans a day').first()).toBeVisible();

    await page
      .getByRole('button', { name: 'Scan example expired.badssl.com (Expired cert)' })
      .click();

    await expect(page).toHaveURL(/\/scan$/);
    await expect(page.getByRole('status').first()).toContainText('Scanning expired.badssl.com');
    await expect(page.getByText(/Exposure score 33\/100/)).toBeVisible();
    await expect(page.getByText('Live result')).toBeVisible();
    expect(bodies).toEqual([{ url: 'https://expired.badssl.com/' }]);

    // The one-shot handoff is gone: reloading the page does not scan again.
    await page.reload();
    await expect(page.getByRole('textbox')).toHaveValue('');
    expect(bodies).toHaveLength(1);

    expect(problems).toEqual([]);
  });

  test('typing a URL in the hero and submitting scans it', async ({ page }) => {
    const bodies = await mockScan(page, (route) => json(route, 200, okBody('https://my-app.dev/')));
    await page.goto('/');

    await page.getByLabel('Website URL to scan').fill('my-app.dev');
    await page.locator('#top').getByRole('button', { name: 'Scan free →' }).click();

    await expect(page.getByText(/Exposure score 33\/100/)).toBeVisible();
    expect(bodies).toEqual([{ url: 'https://my-app.dev/' }]);
  });

  test('an invalid address is rejected in the browser, without calling the API', async ({
    page,
  }) => {
    const bodies = await mockScan(page, (route) => json(route, 200, okBody()));
    await page.goto('/');

    await page.getByLabel('Website URL to scan').fill('not a url');
    await page.locator('#top').getByRole('button', { name: 'Scan free →' }).click();

    await expect(page.getByText(/Enter a website address like/)).toBeVisible();
    expect(bodies).toHaveLength(0);
  });

  test('has the landing sections, FAQ and JSON-LD in the served HTML', async ({
    page,
    request,
  }) => {
    const html = await (await request.get('/')).text();
    expect(html).toContain('"@type":"FAQPage"');
    expect(html).toContain('"@type":"WebApplication"');
    expect(html).toContain('Is scanning safe for my site?');

    await page.goto('/');
    for (const name of [
      /Plain answers, ranked by risk/,
      /Quick answers/,
      /Scan it before someone else does/,
    ]) {
      await expect(page.getByRole('heading', { name })).toBeVisible();
    }
    await expect(page.locator('body')).not.toContainText(/\$\d|coming soon/i);
  });

  test('the sample result replay works', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Replay sample scan/ }).click();
    await expect(page.getByRole('button', { name: 'Replay sample scan' })).toBeVisible({
      timeout: 15_000,
    });
  });

  test('no horizontal overflow', async ({ page }) => {
    await page.goto('/');
    await expectNoHorizontalOverflow(page);
  });
});
