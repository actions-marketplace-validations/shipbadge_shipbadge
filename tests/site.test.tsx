import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { BOT_USER_AGENT, CONTACT_URL, SITE_URL } from '@/lib/site';
import { SCANNER_USER_AGENT } from '@/lib/scanner/identity';
import robots from '@/app/robots';
import sitemap from '@/app/sitemap';
import PrivacyPage from '@/app/privacy/page';
import BotPage from '@/app/bot/page';
import TermsPage from '@/app/terms/page';
import AcceptableUsePage from '@/app/acceptable-use/page';
import DisclaimerPage from '@/app/disclaimer/page';

const root = process.cwd();
const read = (p: string) => readFileSync(resolve(root, p), 'utf8');
const text = (el: React.ReactElement) =>
  renderToStaticMarkup(el)
    .replace(/<style[\s\S]*?<\/style>/g, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/\s+/g, ' ');

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

describe('site constants', () => {
  it('the bot user agent shown on /bot is the one the scanner sends', () => {
    expect(BOT_USER_AGENT).toBe(SCANNER_USER_AGENT);
  });

  it('contact is the issues URL (no email, no social handle)', () => {
    expect(CONTACT_URL).toBe('https://github.com/deploylens/deploylens/issues');
  });
});

describe('static files', () => {
  it('llms.txt documents the free endpoint, the limit and the opt-out', () => {
    const llms = read('public/llms.txt');
    expect(llms).toContain(`POST ${SITE_URL}/api/scan`);
    expect(llms).toContain('{"url"');
    expect(llms).toMatch(/3 scans per day per IP/);
    expect(llms).toContain('User-agent: DeploylensBot');
    expect(llms).toContain(BOT_USER_AGENT);
    expect(llms).toContain(CONTACT_URL);
    expect(llms).not.toMatch(/x40[2]|[removed]|\$\d|wallet/i);
  });

  it('security.txt points to the issues URL and has an Expires field', () => {
    const sec = read('public/.well-known/security.txt');
    expect(sec).toContain(`Contact: ${CONTACT_URL}`);
    expect(sec).toMatch(/^Expires: \d{4}-\d{2}-\d{2}T/m);
    expect(sec).toContain(`Canonical: ${SITE_URL}/.well-known/security.txt`);
    expect(sec).not.toMatch(/mailto:|@/);
  });

  it('robots.txt allows all and names the sitemap', () => {
    const r = robots();
    expect(r.rules).toEqual([{ userAgent: '*', allow: '/' }]);
    expect(r.sitemap).toBe(`${SITE_URL}/sitemap.xml`);
  });

  it('sitemap lists every page under the canonical base', () => {
    expect(sitemap().map((e) => e.url)).toEqual(
      ['', '/scan', '/bot', '/acceptable-use', '/terms', '/privacy', '/disclaimer'].map(
        (p) => `${SITE_URL}${p}`,
      ),
    );
  });
});

describe('Privacy page', () => {
  const privacy = text(createElement(PrivacyPage));

  it('states everything the service actually stores', () => {
    expect(privacy).toMatch(/pseudonymous keyed hash of your IP address/);
    expect(privacy).toMatch(/hostname that was scanned/);
    expect(privacy).toMatch(/kept for 14 days/);
    expect(privacy).toMatch(/cached for up to 10 minutes/);
    expect(privacy).toMatch(/stored for up to 2 days/);
    expect(privacy).toMatch(/redacted previews of any secrets/);
    expect(privacy).toMatch(/IPv4 \/24 or an IPv6 \/48/);
    expect(privacy).toMatch(/aggregate, anonymous statistics/);
    expect(privacy).toMatch(/no accounts/i);
    expect(privacy).toMatch(/no payment data/);
    expect(privacy).toContain('Last updated: December 9, 2026');
  });

  it('does not claim or use Google Analytics', () => {
    expect(privacy).toMatch(/do not use Google Analytics/);
    expect(privacy).not.toMatch(/we use Google Analytics/i);
  });
});

describe('Legal and bot pages', () => {
  const pages = {
    bot: BotPage,
    terms: TermsPage,
    aup: AcceptableUsePage,
    disclaimer: DisclaimerPage,
    privacy: PrivacyPage,
  };

  it.each(Object.entries(pages))(
    '%s has the right brand, contact and no governing-law clause',
    (_n, Page) => {
      const t = text(createElement(Page));
      expect(t).toContain('Deploylens');
      expect(t).not.toMatch(/(?<!Dev)[removed]|x40[2]|[removed]|wallet|governing law|jurisdiction/i);
      expect(t).not.toMatch(/shield(?!bot)/i);
      expect(t).not.toMatch(/@\w+\.\w+/);
    },
  );

  it('the bot page shows the user agent, the opt-out group and the legacy name', () => {
    const t = text(createElement(BotPage));
    expect(t).toContain(BOT_USER_AGENT);
    expect(t).toContain('User-agent: DeploylensBot Disallow: /');
    expect(t).toMatch(/User-agent: [removed].*still honoured/);
    expect(t).toMatch(/GET requests/);
    expect(t).toMatch(/robots\.txt first/);
    expect(t).toMatch(/do not follow per-path robots rules/);
  });

  it.each(['terms', 'aup', 'disclaimer'] as const)('%s is dated December 9, 2026', (key) => {
    expect(text(createElement(pages[key]))).toContain('Last updated: December 9, 2026');
  });
});

describe('hygiene of shipped sources', () => {
  const dirs = ['app', 'components', 'lib/ui', 'public'];
  const files = dirs.flatMap((d) => walk(resolve(root, d))).filter((f) => !f.endsWith('.png'));

  it('has no personal handle, email, wallet or old-brand reference', () => {
    const bad =
      /[removed]Search_AI|x\.com\/|t\.me\/|@gmail|mailto:|\/Users\/|[removed]search\.fun|[removed]Search_AI|x40[2]|[removed]|[removed]|[removed]|googletagmanager|gtag\(|google-analytics/i;
    const hits = files.filter((f) => bad.test(readFileSync(f, 'utf8')));
    expect(hits).toEqual([]);
  });

  it('keeps the owner and the contact route in one place (lib/site.ts)', () => {
    const hits = files.filter(
      (f) =>
        !f.endsWith('lib/site.ts') && /github\.com\/deploylens/.test(readFileSync(f, 'utf8')),
    );
    // Static text files cannot import a constant; test/site.test.tsx pins them to CONTACT_URL.
    expect(hits.map((f) => f.replace(root + '/', '')).sort()).toEqual([
      'public/.well-known/security.txt',
      'public/llms.txt',
    ]);
  });
});
