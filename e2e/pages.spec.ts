import { expect, test } from '@playwright/test';
import { PAGES, collectProblems, expectNoHorizontalOverflow } from './helpers';

test.describe('every page', () => {
  for (const path of PAGES) {
    test(`${path}: renders with no console or hydration errors and no horizontal overflow`, async ({
      page,
    }) => {
      const problems = collectProblems(page);
      const response = await page.goto(path);
      expect(response?.status()).toBe(200);
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      await expect(page.getByRole('banner')).toContainText('Shipbadge');
      await expect(page.getByRole('contentinfo')).toBeVisible();
      await page.waitForLoadState('networkidle');
      await expectNoHorizontalOverflow(page);
      expect(problems).toEqual([]);
    });
  }

  test('the mobile menu opens and links to the scanner', async ({ page, isMobile }) => {
    test.skip(!isMobile, 'mobile menu only');
    await page.goto('/');
    await page.getByRole('button', { name: 'Open menu' }).click();
    await page
      .getByRole('navigation', { name: 'Site menu' })
      .getByRole('link', { name: 'Scanner' })
      .click();
    await expect(page).toHaveURL(/\/scan$/);
  });

  test('footer legal links reach the legal pages', async ({ page }) => {
    await page.goto('/');
    for (const [name, path] of [
      ['Privacy', '/privacy'],
      ['Terms', '/terms'],
      ['Acceptable Use', '/acceptable-use'],
      ['Disclaimer', '/disclaimer'],
    ] as const) {
      await expect(
        page.getByRole('navigation', { name: 'Legal' }).getByRole('link', { name }),
      ).toHaveAttribute('href', path);
    }
  });
});

test.describe('methodology', () => {
  test('lists the scoring numbers and every check group, and the footer links to it', async ({
    page,
  }) => {
    await page.goto('/methodology');
    const body = page.locator('main');
    await expect(body).toContainText('critical finding');
    await expect(body).toContainText('-25');
    await expect(body).toContainText('Session cookies missing flags');
    await expect(body).toContainText('No DMARC record');
    await expect(body).toContainText('Deliberately out of scope');
    await page.goto('/');
    await expect(
      page
        .getByRole('navigation', { name: 'Product' })
        .getByRole('link', { name: 'How scoring works' }),
    ).toHaveAttribute('href', '/methodology');
  });
});

test.describe('legal pages', () => {
  test('privacy states what is stored', async ({ page }) => {
    await page.goto('/privacy');
    const body = page.locator('main');
    await expect(body).toContainText('pseudonymous keyed hash of your IP address');
    await expect(body).toContainText('14 days');
    await expect(body).toContainText('up to 10 minutes');
    await expect(body).toContainText('up to 2 days');
    await expect(body).toContainText('aggregate, anonymous statistics');
    await expect(body).toContainText('no payment data');
    await expect(body).toContainText('We do not use Google Analytics');
    await expect(body).toContainText('Last updated: December 13, 2026');
    await expect(body).toContainText('shipbadge.dev@gmail.com');
    await expect(
      page.locator('a[href="https://github.com/shipbadge/shipbadge/issues"]').first(),
    ).toBeVisible();
  });

  test('terms name the operator, governing law and private contact', async ({ page }) => {
    await page.goto('/terms');
    const main = page.locator('main');
    await expect(main).toContainText('Last updated: December 13, 2026');
    await expect(main).toContainText('Shipbadge is run by Shipbadge');
    await expect(main).toContainText(
      'governed by the laws of the State of Washington, United States',
    );
    await expect(page.locator('main a[href="mailto:shipbadge.dev@gmail.com"]')).toBeVisible();
  });

  test('acceptable use and disclaimer render with their dates', async ({ page }) => {
    for (const [path, date] of [
      ['/acceptable-use', 'December 13, 2026'],
      ['/disclaimer', 'December 9, 2026'],
    ]) {
      await page.goto(path);
      await expect(page.locator('main')).toContainText(`Last updated: ${date}`);
      await expect(page.locator('main')).not.toContainText(/governing law/i);
    }
  });

  test('/bot shows the user agent and the opt-out group', async ({ page }) => {
    await page.goto('/bot');
    const main = page.locator('main');
    await expect(main).toContainText('ShipbadgeBot/1.0 (+https://shipbadge.com/bot)');
    await expect(main.locator('pre')).toHaveText('User-agent: ShipbadgeBot\nDisallow: /');
    await expect(main).toContainText('GET requests');
  });
});

test.describe('headers, metadata and static files', () => {
  test('security headers and noindex are present', async ({ request }) => {
    const res = await request.get('/');
    const h = res.headers();
    expect(h['x-frame-options']).toBe('DENY');
    expect(h['x-content-type-options']).toBe('nosniff');
    expect(h['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(h['strict-transport-security']).toContain('max-age=');
    expect(h['permissions-policy']).toContain('camera=()');
    expect(h['content-security-policy']).toContain("default-src 'self'");
    expect(h['content-security-policy']).not.toContain('unsafe-eval');
    expect(h['x-robots-tag']).toBe('noindex, nofollow');
  });

  test('pages carry noindex meta, a canonical link and Open Graph tags', async ({ page }) => {
    await page.goto('/');
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', /noindex/);
    await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
      'href',
      /^https:\/\/shipbadge\.com\/?$/,
    );
    await expect(page.locator('meta[property="og:image"]')).toHaveAttribute(
      'content',
      /\/og\.png$/,
    );
    await expect(page).toHaveTitle(/Shipbadge/);
  });

  test('static files are served', async ({ request }) => {
    const llms = await request.get('/llms.txt');
    expect(llms.status()).toBe(200);
    expect(await llms.text()).toContain('POST https://shipbadge.com/api/scan');
    const sec = await request.get('/.well-known/security.txt');
    expect(sec.status()).toBe(200);
    const secText = await sec.text();
    expect(secText).toContain(
      'Contact: https://github.com/shipbadge/shipbadge/security/advisories/new',
    );
    expect(secText).not.toContain('https://github.com/shipbadge/shipbadge/issues');
    const robots = await request.get('/robots.txt');
    expect(await robots.text()).toMatch(/User-Agent: \*\s+Allow: \//i);
    const map = await request.get('/sitemap.xml');
    expect(await map.text()).toContain('https://shipbadge.com/scan');
    const favicon = await request.get('/favicon.ico');
    expect(favicon.status()).toBe(200);
    expect(favicon.headers()['content-type']).toMatch(/image\/(x-icon|vnd\.microsoft\.icon)/);
    const og = await request.get('/og.png');
    expect(og.status()).toBe(200);
    expect(og.headers()['content-type']).toBe('image/png');
    expect((await og.body()).length).toBeLessThan(300 * 1024);
  });
});

test.describe('header nav', () => {
  for (const width of [1200, 1280, 1440]) {
    test(`Docs and About fit beside the other links at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 800 });
      await page.goto('/');
      const nav = page.getByRole('navigation', { name: 'Main' });
      await expect(nav.getByRole('link', { name: 'Docs' })).toHaveAttribute('href', '/docs');
      await expect(nav.getByRole('link', { name: 'About' })).toHaveAttribute('href', '/about');
      const brand = await page.getByRole('link', { name: 'Shipbadge home' }).boundingBox();
      const first = await nav.getByRole('link').first().boundingBox();
      const last = await nav.getByRole('link', { name: 'About' }).boundingBox();
      const scan = await page.getByRole('button', { name: 'Scan free', exact: true }).boundingBox();
      expect(brand!.x + brand!.width).toBeLessThanOrEqual(first!.x);
      expect(last!.x + last!.width).toBeLessThanOrEqual(scan!.x);
      await expectNoHorizontalOverflow(page);
    });
  }
});
