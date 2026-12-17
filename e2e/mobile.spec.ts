import { expect, test } from '@playwright/test';
import { PAGES, badgeBody, json, mockScan, okBody, shareableBody } from './helpers';

const WIDTHS = [320, 390];

interface Audit {
  smallTargets: string[];
  smallText: string[];
}

/** Measure tap targets and text sizes in the page as rendered right now. */
async function audit(page: import('@playwright/test').Page): Promise<Audit> {
  return page.evaluate(() => {
    const visible = (el: Element) => {
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      return (
        r.width > 0 &&
        r.height > 0 &&
        cs.visibility !== 'hidden' &&
        cs.display !== 'none' &&
        // The skip link sits above the viewport until focused.
        r.bottom > 0
      );
    };
    const label = (el: Element) =>
      `${el.tagName.toLowerCase()} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 40)}"`;

    const smallTargets: string[] = [];
    for (const el of document.querySelectorAll('a[href], button, input, summary')) {
      if (!visible(el)) continue;
      // A link inside a sentence is running text; it is allowed to be line height.
      if (el.tagName === 'A') {
        const block = el.closest('p, li, span, h2, h3');
        const own = (el.textContent || '').trim().length;
        const whole = (block?.textContent || '').trim().length;
        if (block && block.tagName !== 'LI' && whole > own + 8) continue;
        if (block && block.tagName === 'LI' && whole > own + 8) continue;
      }
      const r = el.getBoundingClientRect();
      if (r.height < 43.5 || r.width < 43.5) {
        smallTargets.push(`${label(el)} ${Math.round(r.width)}x${Math.round(r.height)}`);
      }
    }

    const smallText: string[] = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const text = (n.textContent || '').trim();
      const el = n.parentElement;
      if (!el || text.length <= 15 || !visible(el)) continue;
      if (['SCRIPT', 'STYLE', 'NOSCRIPT'].includes(el.tagName)) continue;
      const size = parseFloat(getComputedStyle(el).fontSize);
      if (size < 12) smallText.push(`${size}px "${text.slice(0, 40)}"`);
    }
    return { smallTargets, smallText };
  });
}

test.describe('mobile tap targets and text size', () => {
  test.skip(({ isMobile }) => !isMobile, 'mobile project only');

  for (const width of WIDTHS) {
    for (const path of PAGES) {
      test(`${path} at ${width}px`, async ({ page }) => {
        await page.setViewportSize({ width, height: 844 });
        await page.goto(path);
        await page.waitForLoadState('networkidle');
        const result = await audit(page);
        expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
        expect(result.smallText, 'text under 12px').toEqual([]);
      });
    }

    test(`scan result and error states at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      await mockScan(page, (route) => json(route, 200, okBody('https://my-app.dev/')));
      await page.goto('/scan');
      await page.getByLabel('Website URL to scan').fill('my-app.dev');
      await page.getByRole('button', { name: /Run free quick scan/ }).click();
      await expect(page.getByText(/Exposure score 33\/100/)).toBeVisible();
      const result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);
    });
    test(`AI-ready card (demo, rows expanded) at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      await page.goto('/scan?demo=1');
      const card = page.getByTestId('ai-readiness-card');
      await expect(card).toBeVisible();
      for (const summary of await card.locator('summary').all()) await summary.click();
      const result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);
      const { scrollWidth, clientWidth } = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));
      expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
    });

    test(`share panel, shared report page and its 404 at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      await mockScan(page, (route) => json(route, 200, shareableBody('https://my-app.dev/')));
      await page.route('**/api/share', (route) =>
        json(route, 201, {
          success: true,
          id: 'AbCdEfGhIjKlMnOpQrStUv',
          path: '/r/AbCdEfGhIjKlMnOpQrStUv',
          expiresAt: '2027-01-08T12:00:00.000Z',
        }),
      );
      await page.goto('/scan');
      await page.getByLabel('Website URL to scan').fill('my-app.dev');
      await page.getByRole('button', { name: /Run free quick scan/ }).click();
      await page.getByRole('button', { name: /create share link/i }).click();
      await expect(page.getByTestId('share-panel')).toBeVisible();
      let result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);

      await page.goto(`/r/${process.env.E2E_SHARE_ID}`);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('shared-example.test');
      result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);

      await page.goto('/r/AbCdEfGhIjKlMnOpQrStUv');
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);
    });

    test(`badge section and badge page at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      const { token, body } = badgeBody();
      await mockScan(page, (route) => json(route, 200, body));
      await page.goto('/scan');
      await page.getByLabel('Website URL to scan').fill('my-app.dev');
      await page.getByRole('button', { name: /Run free quick scan/ }).click();
      await expect(page.getByTestId('ai-badge')).toBeVisible();
      let result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);
      await page.goto(`/badge/${token}`);
      result = await audit(page);
      expect(result.smallTargets, 'interactive elements under 44x44').toEqual([]);
      expect(result.smallText, 'text under 12px').toEqual([]);
    });
  }
});

test.describe('For AI agents code cards on narrow phones', () => {
  test.skip(({ isMobile }) => !isMobile, 'mobile project only');

  for (const width of [320, 360]) {
    test(`header, buttons and text are not clipped at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      await page.goto('/#agents');
      await page.waitForLoadState('networkidle');
      await expect(page.locator('#agents pre')).toHaveCount(2);
      const result = await page.evaluate(() => {
        const out: string[] = [];
        for (const pre of document.querySelectorAll('#agents pre')) {
          const card = pre.parentElement!;
          const box = card.getBoundingClientRect();
          const header = card.firstElementChild!;
          const button = header.querySelector('button')!;
          const name = [...header.querySelectorAll('span')].find((e) =>
            /\.(sh|txt)$/.test((e.textContent || '').trim()),
          )!;
          for (const [what, el] of [
            ['button', button],
            ['file name', name],
          ] as const) {
            const r = el.getBoundingClientRect();
            if (r.left < box.left - 0.5 || r.right > box.right + 0.5)
              out.push(`${what} outside card`);
            if (parseFloat(getComputedStyle(el).fontSize) < 12.5)
              out.push(`${what} text under 12.5px`);
          }
          const br = button.getBoundingClientRect();
          if (br.width < 43.5 || br.height < 43.5) out.push('button under 44x44');
          const hr = header.getBoundingClientRect();
          if (br.bottom > hr.bottom + 0.5) out.push('button overflows the header');
          if (card.scrollWidth > card.clientWidth + 1) out.push('card content is clipped');
        }
        return out;
      });
      expect(result).toEqual([]);
    });
  }
});
