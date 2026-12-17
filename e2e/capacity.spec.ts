import { expect, test, type Page } from '@playwright/test';
import { collectProblems, expectNoHorizontalOverflow, json, mockScan, okBody } from './helpers';

const WIDTHS = [320, 390];

async function run(page: Page, url = 'my-app.dev') {
  await page.goto('/scan');
  await page.getByLabel('Website URL to scan').fill(url);
  await page.getByRole('button', { name: /Run free quick scan/ }).click();
}

const alert = (page: Page) => page.getByRole('alert').filter({ hasText: /./ }).last();

/** Every visible button in the busy help is a 44 px target and every text is at least 12.5 px. */
async function expectBusyLayout(page: Page) {
  const help = page.getByTestId('busy-help');
  await expect(help).toBeVisible();
  const issues = await help.evaluate((root) => {
    const out: string[] = [];
    for (const b of root.querySelectorAll('button')) {
      const r = b.getBoundingClientRect();
      if (r.height < 43.5) out.push(`button ${b.textContent} ${Math.round(r.height)}px high`);
    }
    for (const p of root.querySelectorAll('p, button')) {
      const size = parseFloat(getComputedStyle(p).fontSize);
      if (size < 12.5) out.push(`${size}px "${(p.textContent || '').slice(0, 30)}"`);
    }
    return out;
  });
  expect(issues).toEqual([]);
  await expectNoHorizontalOverflow(page);
}

const CASES = [
  {
    name: 'daily limit',
    status: 429,
    body: { success: false, error: 'x', code: 'RATE_LIMITED' },
    wait: '16023',
    text: ['Free scan limit reached', 'resets in about 4h 27m', 'have all been used'],
    examples: false,
  },
  {
    name: 'site limit',
    status: 429,
    body: { success: false, error: 'x', code: 'TARGET_LIMIT' },
    wait: '7200',
    text: [
      "This site has reached today's scan limit.",
      'limit resets in about 2h',
      'not a finding',
    ],
    examples: true,
  },
  {
    name: 'burst',
    status: 429,
    body: { success: false, error: 'x', code: 'RATE_LIMITED_BURST' },
    wait: '10',
    text: ['Wait a few seconds', 'Retry in about 10s', 'within a few seconds'],
    examples: false,
  },
  {
    name: 'scanner busy',
    status: 503,
    body: { success: false, error: 'x', code: 'SCANNER_BUSY' },
    wait: '5',
    text: ['scanner is busy', 'Retry in about 5s', 'at capacity'],
    examples: true,
  },
] as const;

test.describe('busy and limit messages', () => {
  for (const c of CASES) {
    test(`${c.name}: why, when, cached examples, 10-minute cache; no raw code`, async ({
      page,
    }) => {
      const problems = collectProblems(page);
      await mockScan(page, (route) => json(route, c.status, c.body, { 'Retry-After': c.wait }));
      await run(page);
      for (const t of c.text) await expect(alert(page)).toContainText(t);
      if (c.examples) {
        await expect(alert(page)).toContainText('usually served from the cache');
        await expect(
          page.getByTestId('busy-help').getByRole('button', { name: 'example.com' }),
        ).toBeVisible();
      } else {
        // refused before the cache is looked at: no example chips, and no promise they are free
        await expect(page.getByTestId('busy-help')).not.toContainText('example');
        await expect(
          page.getByTestId('busy-help').getByRole('button', { name: 'example.com' }),
        ).toHaveCount(0);
      }
      await expect(alert(page)).toContainText(
        'Home-page results are normally cached for 10 minutes',
      );
      await expect(alert(page)).not.toContainText(/RATE_LIMITED|TARGET_LIMIT|SCANNER_BUSY/);
      await expectBusyLayout(page);
      expect(problems.filter((p) => !/429|503/.test(p))).toEqual([]);
    });
  }

  test('a real RATE_LIMITED answer shows no example chips, so none can be clicked into the same wall', async ({
    page,
  }) => {
    await mockScan(page, (route) =>
      json(route, 429, { success: false, code: 'RATE_LIMITED' }, { 'Retry-After': '600' }),
    );
    await run(page);
    await expect(alert(page)).toContainText('Free scan limit reached');
    await expect(
      page.getByTestId('busy-help').getByRole('button', { name: 'example.com' }),
    ).toHaveCount(0);
  });

  test('choosing an example from the message scans it', async ({ page }) => {
    let first = true;
    const bodies = await mockScan(page, (route) =>
      first
        ? ((first = false),
          json(route, 429, { success: false, code: 'TARGET_LIMIT' }, { 'Retry-After': '60' }))
        : json(route, 200, {
            ...okBody('https://example.com/'),
            cached: true,
            cachedAt: new Date().toISOString(),
          }),
    );
    await run(page);
    await page.getByTestId('busy-help').getByRole('button', { name: 'example.com' }).click();
    await expect(page.getByTestId('cached-note')).toBeVisible();
    await expect(page.getByText('Cached result', { exact: true })).toBeVisible();
    expect(bodies.at(-1)).toEqual({ url: 'https://example.com/' });
  });

  test('a capped site with a stored report shows it with the time and the limit sentence', async ({
    page,
  }) => {
    await mockScan(page, (route) =>
      json(route, 200, {
        ...okBody(),
        cached: true,
        stale: true,
        cachedAt: '2026-12-10T08:30:00.000Z',
      }),
    );
    await run(page);
    const note = page.getByTestId('stale-note');
    await expect(note).toContainText('Showing the latest result from');
    await expect(note).toContainText("This site has reached today's scan limit.");
    await expect(page.getByText('Stale result', { exact: true })).toBeVisible();
    await expect(page.getByTestId('cached-note')).toHaveCount(0);
  });

  for (const width of WIDTHS) {
    test(`layout at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 800 });
      await mockScan(page, (route) =>
        json(route, 429, { success: false, code: 'TARGET_LIMIT' }, { 'Retry-After': '90000' }),
      );
      await run(page);
      await expect(alert(page)).toContainText('limit resets in about 25h');
      await expectBusyLayout(page);
    });
  }
});

test.describe('team tier interest', () => {
  test('one honest question, a yes and a no; an answer is sent, thanks persists across reloads', async ({
    page,
  }) => {
    const problems = collectProblems(page);
    const posts: string[] = [];
    await page.route('**/api/interest', (route) => {
      posts.push(route.request().postData() ?? '');
      return route.fulfill({ status: 204 });
    });
    await page.goto('/');
    const section = page.locator('#team-interest');
    await section.scrollIntoViewIfNeeded();
    await expect(section).toContainText('Shipbadge is free.');
    await expect(section).toContainText('nothing is for sale');
    await expect(section.getByRole('button')).toHaveCount(2);
    await expect(section.getByRole('button', { name: 'Not for us' })).toBeVisible();
    await section.getByRole('button', { name: "Yes, I'd use it" }).click();
    await expect(section).toContainText('Thanks! No email, no tracking.');
    expect(posts).toEqual(['{"choice":"team"}']);
    await page.reload();
    await expect(page.locator('#team-interest')).toContainText('Thanks! No email, no tracking.');
    await expect(page.locator('#team-interest').getByRole('button')).toHaveCount(0);
    expect(posts).toHaveLength(1);
    expect(problems).toEqual([]);
  });

  test('"Not for us" is sent as choice no', async ({ page }) => {
    const posts: string[] = [];
    await page.route('**/api/interest', (route) => {
      posts.push(route.request().postData() ?? '');
      return route.fulfill({ status: 204 });
    });
    await page.goto('/');
    await page.locator('#team-interest').getByRole('button', { name: 'Not for us' }).click();
    await expect(page.locator('#team-interest')).toContainText('Thanks!');
    expect(posts).toEqual(['{"choice":"no"}']);
  });

  test('a failed count is not remembered', async ({ page }) => {
    await page.route('**/api/interest', (route) => route.fulfill({ status: 503, body: '{}' }));
    await page.goto('/');
    await page.locator('#team-interest').getByRole('button', { name: "Yes, I'd use it" }).click();
    await expect(page.locator('#team-interest')).toContainText('could not be sent');
    await page.reload();
    await expect(page.locator('#team-interest').getByRole('button')).toHaveCount(2);
  });

  for (const width of WIDTHS) {
    test(`layout at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 800 });
      await page.goto('/');
      const section = page.locator('#team-interest');
      await section.scrollIntoViewIfNeeded();
      const box = await section.getByRole('button').first().boundingBox();
      expect(box!.height).toBeGreaterThanOrEqual(43.5);
      expect(box!.width).toBeGreaterThanOrEqual(43.5);
      const size = await section
        .locator('p')
        .first()
        .evaluate((p) => parseFloat(getComputedStyle(p).fontSize));
      expect(size).toBeGreaterThanOrEqual(12.5);
      await expectNoHorizontalOverflow(page);
    });
  }
});
