import { expect, test } from '@playwright/test';
import { collectProblems, expectNoHorizontalOverflow } from './helpers';

test.describe('404 page', () => {
  test('an unknown path returns 404 with the branded page and a noindex meta', async ({ page }) => {
    const problems = collectProblems(page);
    const response = await page.goto('/this-page-does-not-exist');
    expect(response?.status()).toBe(404);
    await expect(page.getByRole('heading', { level: 1, name: 'Page not found' })).toBeVisible();
    await expect(page.getByRole('banner')).toContainText('Deploylens');
    await expect(page.getByRole('contentinfo')).toBeVisible();
    const robots = await page
      .locator('meta[name="robots"]')
      .evaluateAll((els) => els.map((el) => el.getAttribute('content')));
    expect(robots.length).toBeGreaterThan(0);
    for (const content of robots) expect(content).toMatch(/noindex/);
    await expect(page).toHaveTitle(/Page not found/);
    await expect(
      page.getByRole('main').getByRole('link', { name: 'Back to home' }),
    ).toHaveAttribute('href', '/');
    await expect(
      page.getByRole('main').getByRole('link', { name: 'Scan a site free' }),
    ).toHaveAttribute('href', '/scan');
    await expectNoHorizontalOverflow(page);
    // The browser logs the 404 response itself as a console error; anything else is a real problem.
    expect(problems.filter((p) => !p.includes('status of 404'))).toEqual([]);
  });

  test('a nested unknown path is a 404 too, and the scan link works', async ({ page }) => {
    const response = await page.goto('/docs/nothing/here');
    expect(response?.status()).toBe(404);
    await page.getByRole('main').getByRole('link', { name: 'Scan a site free' }).click();
    await expect(page).toHaveURL(/\/scan$/);
  });

  test('tap targets are at least 44px and text at least 12.5px on a phone', async ({
    page,
    isMobile,
  }) => {
    test.skip(!isMobile, 'mobile project only');
    await page.goto('/missing');
    const result = await page.evaluate(() => {
      const small: string[] = [];
      for (const el of document.querySelectorAll('main a[href], main button')) {
        const r = el.getBoundingClientRect();
        if (r.height < 43.5 || r.width < 43.5)
          small.push(`${el.textContent} ${r.width}x${r.height}`);
      }
      const text: string[] = [];
      for (const el of document.querySelectorAll('main *')) {
        if (
          !el.childNodes.length ||
          ![...el.childNodes].some((n) => n.nodeType === 3 && n.textContent?.trim())
        )
          continue;
        const size = parseFloat(getComputedStyle(el).fontSize);
        if (size < 12.5) text.push(`${size}px ${el.textContent?.slice(0, 30)}`);
      }
      return { small, text };
    });
    expect(result.small).toEqual([]);
    expect(result.text).toEqual([]);
  });
});
