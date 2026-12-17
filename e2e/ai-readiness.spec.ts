import { expect, test } from '@playwright/test';
import {
  badgeBody,
  collectProblems,
  expectNoHorizontalOverflow,
  json,
  mintE2eBadgeToken,
  mockScan,
} from './helpers';

test.describe('AI-ready card', () => {
  test('/scan?demo=1 shows the card with seven rows, the bot chips and the reach-80/80 note', async ({
    page,
  }) => {
    const problems = collectProblems(page);
    await page.goto('/scan?demo=1');
    const card = page.getByTestId('ai-readiness-card');
    await expect(card).toBeVisible();
    await expect(card.getByRole('heading', { name: /AI-ready 70\/100/ })).toBeVisible();
    await expect(card.getByRole('img', { name: 'AI-ready score 70 out of 100' })).toBeVisible();
    await expect(card.locator('[data-testid^="ai-check-"]')).toHaveCount(7);
    await expect(card.getByTestId('ai-bots').getByRole('listitem')).toHaveCount(7);
    await expect(card.getByTestId('ai-badge-note')).toContainText('Reach 80/80');
    await expect(page.getByTestId('ai-badge')).toHaveCount(0);

    // Expandable detail.
    const first = card.getByTestId('ai-check-llms_txt');
    await first.getByText('What we saw').click();
    await expect(first.getByLabel('Evidence for llms.txt')).toBeVisible();
    await expectNoHorizontalOverflow(page);
    expect(problems).toEqual([]);
  });

  test('a site at 80/80 gets the badge preview, the embed snippet and a 44px copy button', async ({
    page,
    context,
  }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => undefined);
    const { token, body } = badgeBody();
    await mockScan(page, (route) => json(route, 200, body));
    await page.goto('/scan');
    await page.getByLabel('Website URL to scan').fill('my-app.dev');
    await page.getByRole('button', { name: /Run free quick scan/ }).click();

    const box = page.getByTestId('ai-badge');
    await expect(box).toBeVisible();
    await expect(page.getByTestId('ai-badge-note')).toHaveCount(0);
    const img = box.getByRole('img', { name: /agent-ready · AI 92 · Security 97/ });
    await expect(img).toHaveAttribute('src', `/badge/${token}.svg`);
    // The hosted image really renders from the live badge route.
    await expect
      .poll(() => img.evaluate((el: HTMLImageElement) => el.complete && el.naturalWidth > 0))
      .toBe(true);

    const snippet = await page.getByTestId('ai-badge-snippet').textContent();
    expect(snippet).toContain(`<a href="https://shipbadge.com/badge/${token}">`);
    expect(snippet).toContain(`src="https://shipbadge.com/badge/${token}.svg"`);
    expect(snippet).toMatch(/alt="Shipbadge agent-ready badge" width="\d+" height="22"/);
    // The snippet and the preview are sized for the SVG the server really draws (host included).
    const svg = await (await page.request.get(`/badge/${token}.svg`)).text();
    const drawn = /<svg [^>]*width="(\d+)"/.exec(svg)![1];
    expect(snippet).toContain(`width="${drawn}" height="22"`);
    await expect(img).toHaveAttribute('width', drawn);
    const host = /Security 97 · ([^"]+)"/.exec(svg)![1];
    expect(host).toMatch(/\./);
    await expect(img).toHaveAccessibleName(new RegExp(`Security 97 · ${host}$`));

    const copy = box.getByRole('button', { name: /Copy badge embed/ });
    const rect = await copy.boundingBox();
    expect(rect!.height).toBeGreaterThanOrEqual(43.5);
    expect(rect!.width).toBeGreaterThanOrEqual(43.5);

    // The Markdown twin sits beside it; both stay inside the card (wrapping on a narrow screen).
    const md = box.getByRole('button', { name: 'Copy Markdown' });
    await md.click();
    await expect
      .poll(() => page.evaluate(() => navigator.clipboard.readText()).catch(() => null))
      .toBe(
        `[![Shipbadge agent-ready badge](https://shipbadge.com/badge/${token}.svg)](https://shipbadge.com/badge/${token})`,
      );
    const boxRect = (await box.boundingBox())!;
    for (const b of [copy, md]) {
      const r = (await b.boundingBox())!;
      expect(r.x).toBeGreaterThanOrEqual(boxRect.x - 0.5);
      expect(r.x + r.width).toBeLessThanOrEqual(boxRect.x + boxRect.width + 0.5);
    }
    await expectNoHorizontalOverflow(page);
  });
});

test.describe('badge routes', () => {
  test('the SVG for a valid token: image/svg+xml, hour cache, both scores, accessible', async ({
    request,
  }) => {
    const token = mintE2eBadgeToken('my-app.dev', 97, 92);
    const res = await request.get(`/badge/${token}.svg`);
    expect(res.status()).toBe(200);
    expect(res.headers()['content-type']).toMatch(/^image\/svg\+xml/);
    expect(res.headers()['cache-control']).toBe('public, max-age=3600, s-maxage=3600');
    const svg = await res.text();
    expect(svg).toContain('role="img"');
    // the host from the signed token is on the badge itself
    expect(svg).toContain(
      'aria-label="Shipbadge · agent-ready · AI 92 · Security 97 · my-app.dev"',
    );
    expect(svg).toContain('>my-app.dev</text>');
  });

  test('an invalid, tampered or expired token gets the neutral grey SVG, never an error', async ({
    request,
  }) => {
    const good = mintE2eBadgeToken('my-app.dev', 97, 92);
    const [payload] = good.split('.');
    const expired = mintE2eBadgeToken('my-app.dev', 97, 92, -10);
    for (const seg of ['garbage', `${payload}.AAAAAAAAAAAAAAAAAAAAAA`, expired]) {
      const res = await request.get(`/badge/${seg}.svg`);
      expect(res.status()).toBe(200);
      expect(res.headers()['content-type']).toMatch(/^image\/svg\+xml/);
      expect(res.headers()['cache-control']).toBe('public, max-age=300, s-maxage=300');
      expect(await res.text()).toContain('aria-label="Shipbadge · scan your site"');
    }
  });

  test('the verification page shows host, both scores, expiry and the CTA; no horizontal overflow', async ({
    page,
  }) => {
    const token = mintE2eBadgeToken('my-app.dev', 97, 92);
    const res = await page.goto(`/badge/${token}`);
    expect(res?.status()).toBe(200);
    expect(res?.headers()['x-robots-tag']).toMatch(/noindex/);
    await expect(page.getByRole('heading', { name: 'Shipbadge agent-ready badge' })).toBeVisible();
    await expect(page.getByText('my-app.dev', { exact: true })).toBeVisible();
    await expect(page.getByText('97 / 100')).toBeVisible();
    await expect(page.getByText('92 / 100')).toBeVisible();
    await expect(page.getByText('Valid until')).toBeVisible();
    const cta = page.getByRole('link', { name: 'Scan your own site' });
    await expect(cta).toHaveAttribute('href', '/scan');
    const box = await cta.boundingBox();
    expect(box!.height).toBeGreaterThanOrEqual(43.5);
    await expectNoHorizontalOverflow(page);
  });

  test('the page for a bad token says so (200, with the CTA)', async ({ page }) => {
    const res = await page.goto('/badge/not-a-token');
    expect(res?.status()).toBe(200);
    await expect(page.getByRole('heading', { name: 'Badge not valid' })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Scan your own site' })).toBeVisible();
  });
});

test.describe('landing: Agent exposure', () => {
  test('has the section, the nav anchor and the FAQ entry', async ({ page, isMobile }) => {
    await page.goto('/');
    await expect(
      page.getByRole('heading', { name: /What can AI agents see on your site/ }),
    ).toBeVisible();
    await expect(page.locator('#agent-exposure')).toBeVisible();
    if (!isMobile) {
      await expect(
        page
          .getByRole('navigation', { name: 'Main' })
          .getByRole('link', { name: 'Agent exposure' }),
      ).toBeVisible();
    }
    await expect(page.getByText('What is the AI-ready score?')).toBeVisible();
    await expectNoHorizontalOverflow(page);
  });
});
