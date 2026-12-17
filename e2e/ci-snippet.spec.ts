import { expect, test } from '@playwright/test';
import { collectProblems, expectNoHorizontalOverflow, json, mockScan, okBody } from './helpers';

test.describe('Gate this in CI', () => {
  test('a real result offers the step, prefilled with the scanned site, and it fits the screen', async ({
    page,
  }) => {
    const problems = collectProblems(page);
    await mockScan(page, (route) => json(route, 200, okBody('https://my-app.dev/')));
    await page.goto('/scan');
    await page.getByLabel('Website URL to scan').fill('my-app.dev');
    await page.getByRole('button', { name: /Run free quick scan/ }).click();

    const card = page.getByTestId('ci-snippet');
    await expect(card).toBeVisible();
    await card.getByText('Gate this in CI').click();
    const code = page.getByTestId('ci-snippet-code');
    await expect(code).toContainText("url: 'https://my-app.dev/'");
    await expect(code).toContainText('fail-on: high');
    await expect(card).toContainText('Only scan sites you own');

    const cardBox = (await card.boundingBox())!;
    const copy = card.getByRole('button', { name: 'Copy CI step' });
    for (const el of [code, copy]) {
      const r = (await el.boundingBox())!;
      expect(r.x).toBeGreaterThanOrEqual(cardBox.x - 0.5);
      expect(r.x + r.width).toBeLessThanOrEqual(cardBox.x + cardBox.width + 0.5);
    }
    await expectNoHorizontalOverflow(page);
    expect(problems).toEqual([]);
  });

  test('is hidden on the sample report (?demo=1), like Copy AI fix prompt', async ({ page }) => {
    await page.goto('/scan?demo=1');
    await expect(page.getByText('Sample report').first()).toBeVisible();
    await expect(page.getByRole('button', { name: 'Copy AI fix prompt' })).toHaveCount(0);
    await expect(page.getByTestId('ci-snippet')).toHaveCount(0);
  });
});
