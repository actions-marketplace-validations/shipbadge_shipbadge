/**
 * Site-wide constants. The repository owner, the canonical host and the contact route live here
 * and nowhere else, so a move to a new GitHub org or a new domain is a one-file change.
 */

/** Canonical origin used by the sitemap, canonical links, Open Graph and JSON-LD. */
export const SITE_URL = 'https://deploylens.app';

/** Public source repository (private until launch). */
export const REPO_URL = 'https://github.com/deploylens/deploylens';

/** Where abuse reports, opt-outs, security reports and questions go. No email, no social handle. */
export const CONTACT_URL = `${REPO_URL}/issues`;

/** The user agent the scanner sends, with its documentation page. */
export const BOT_USER_AGENT = `DeploylensBot/1.0 (+${SITE_URL}/bot)`;

/**
 * Search engines may index the site only when SITE_INDEXABLE=true at build time. Until launch the
 * default is false: pages carry `noindex` and every response gets `X-Robots-Tag: noindex`.
 */
export const SITE_INDEXABLE = process.env.SITE_INDEXABLE === 'true';

export const LAST_UPDATED = 'December 9, 2026';
