/**
 * Site-wide constants. The repository owner, the canonical host and the contact route live here
 * and nowhere else, so a move to a new GitHub org or a new domain is a one-file change.
 */

/** Canonical origin used by the sitemap, canonical links, Open Graph and JSON-LD. */
export const SITE_URL = 'https://shipbadge.com';

/** Public source repository. */
export const REPO_URL = 'https://github.com/shipbadge/shipbadge';

/** Where the CLI and the GitHub Action are published. */
export const NPM_URL = 'https://www.npmjs.com/package/shipbadge';
export const ACTION_MARKETPLACE_URL = 'https://github.com/marketplace/actions/shipbadge-scan';

/** The brand's X (Twitter) account. */
export const X_HANDLE = '@shipbadge';
export const X_URL = 'https://x.com/shipbadge';

/** Where public questions, abuse reports and opt-outs go. */
export const CONTACT_URL = `${REPO_URL}/issues`;

/** Who runs the site, named on the legal pages. */
export const OPERATOR_NAME = 'Shipbadge';

/** Private contact: privacy requests, security reports and anything that should not be public. */
export const CONTACT_EMAIL = 'shipbadge.dev@gmail.com';
export const CONTACT_MAILTO = `mailto:${CONTACT_EMAIL}`;

/** The law that governs the Terms of Service. */
export const GOVERNING_LAW = 'the State of Washington, United States';

/** The user agent the scanner sends, with its documentation page. */
export const BOT_USER_AGENT = `ShipbadgeBot/1.0 (+${SITE_URL}/bot)`;

/**
 * Search engines may index the site only when SITE_INDEXABLE=true at build time. Until launch the
 * default is false: pages carry `noindex` and every response gets `X-Robots-Tag: noindex`.
 */
export const SITE_INDEXABLE = process.env.SITE_INDEXABLE === 'true';

/** Pages whose text changed on December 10, 2026 (the interest counter, the scan limits) carry this date instead. */
export const LAST_UPDATED_DEC_10 = 'December 10, 2026';
export const LAST_UPDATED_DEC_12 = 'December 12, 2026';
export const LAST_UPDATED = 'December 9, 2026';
