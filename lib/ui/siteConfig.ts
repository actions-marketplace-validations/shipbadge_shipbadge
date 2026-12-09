/** Site switches and copy that product may want to change without touching components. */
import { CONTACT_URL } from '@/lib/site';

/** Free-scan limit copy. Matches the scanner's per-IP daily limit (SCAN_DAILY_LIMIT, default 3). */
export const FREE_SCANS_LABEL = '3 free scans a day';

/** Shown under the scan form. */
export const SCAN_FORM_NOTE = 'Free quick scan · read-only';

export const BRAND = {
  name: 'Deploylens',
  tagline: 'Free exposure scan for AI-built apps',
  domain: 'deploylens.app',
} as const;

export interface SiteLink {
  label: string;
  to: string;
}

/** Landing-page sections, in page order. */
export const SECTION_LINKS: SiteLink[] = [
  { label: 'Quantum-safe', to: 'quantum' },
  { label: 'How it works', to: 'how' },
  { label: 'Agent exposure', to: 'agent-exposure' },
  { label: 'For agents', to: 'agents' },
  { label: 'FAQ', to: 'faq' },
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
  { url: 'https://expired.badssl.com/', label: 'expired.badssl.com', hint: 'Expired cert' },
  {
    url: 'https://self-signed.badssl.com/',
    label: 'self-signed.badssl.com',
    hint: 'Untrusted cert',
  },
  { url: 'http://http.badssl.com/', label: 'http.badssl.com', hint: 'No HTTPS' },
  { url: 'https://example.com/', label: 'example.com', hint: 'P-256 CA + headers' },
];
