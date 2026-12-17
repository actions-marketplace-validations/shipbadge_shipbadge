/** Site switches and copy that product may want to change without touching components. */
import { CONTACT_URL } from '@/lib/site';
import { freeScansLabel } from '@/lib/limits';

/**
 * Free-scan limit copy for the first paint: the default per-IP daily limit (lib/limits.ts). The
 * client swaps in the live SCAN_DAILY_LIMIT from /api/capabilities (see useFreeScansLabel).
 */
export const FREE_SCANS_LABEL = freeScansLabel();

/** Link to a landing-page section from any page. */
export const sectionHref = (id: string) => `/#${id}`;

/** Shown under the scan form. */
export const SCAN_FORM_NOTE = 'Free quick scan · read-only';

export const BRAND = {
  name: 'Shipbadge',
  tagline: 'Free security scan for AI-built apps',
  domain: 'shipbadge.com',
} as const;

export interface SiteLink {
  label: string;
  to: string;
}

/** Landing-page sections, in page order. */
export const SECTION_LINKS: SiteLink[] = [
  { label: 'How it works', to: 'how' },
  { label: 'Agent exposure', to: 'agent-exposure' },
  { label: 'For agents', to: 'agents' },
  { label: 'Quantum-safe', to: 'quantum' },
  { label: 'FAQ', to: 'faq' },
];

/** Site pages linked from the header after the landing-page sections. */
export const PAGE_LINKS: SiteLink[] = [
  { label: 'Docs', to: '/docs' },
  { label: 'About', to: '/about' },
];

export const LEGAL_LINKS: SiteLink[] = [
  { label: 'Privacy', to: '/privacy' },
  { label: 'Terms', to: '/terms' },
  { label: 'Acceptable Use', to: '/acceptable-use' },
  { label: 'Disclaimer', to: '/disclaimer' },
];

export const COMMUNITY_LINKS: SiteLink[] = [{ label: 'Contact and issues', to: CONTACT_URL }];

export interface ExampleTarget {
  url: string;
  label: string;
  hint: string;
}

/** Public purpose-built test sites visitors can scan in 1 click to see real findings. */
export const EXAMPLE_TARGETS: readonly ExampleTarget[] = [
  { url: 'https://shipbadge.com/', label: 'shipbadge.com', hint: 'Passing' },
  { url: 'https://example.com/', label: 'example.com', hint: 'P-256 CA + headers' },
  { url: 'https://expired.badssl.com/', label: 'expired.badssl.com', hint: 'Expired cert' },
  {
    url: 'https://self-signed.badssl.com/',
    label: 'self-signed.badssl.com',
    hint: 'Untrusted cert',
  },
  { url: 'http://http.badssl.com/', label: 'http.badssl.com', hint: 'No HTTPS' },
];
