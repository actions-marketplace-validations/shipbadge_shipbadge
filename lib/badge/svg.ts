/**
 * Badge SVG (Shields style). Pure string rendering with no dependencies, so the server route and
 * the result page's embed snippet size it the same way.
 */

export const BADGE_HEIGHT = 22;
const CHAR_WIDTH = 6.6;
const PAD = 16;

const textWidth = (s: string) => Math.ceil(s.length * CHAR_WIDTH) + PAD;

export function escapeXml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export interface BadgeScores {
  ai: number;
  security: number;
  /** The scanned host (from the signed token), shown on the badge so it cannot pass for another site. */
  host?: string;
}

/** Longest host drawn in full; a longer one is cut on the LEFT (ellipsis first) so the real domain stays visible. */
export const MAX_HOST_CHARS = 32;

/**
 * The host as drawn: unchanged up to MAX_HOST_CHARS characters. A longer one keeps its tail after
 * an ellipsis, and the cut moves forward to the next '.' so the text starts at a label boundary
 * (never mid-label) whenever the kept part has a dot.
 */
export function displayHost(host: string): string {
  if (host.length <= MAX_HOST_CHARS) return host;
  const kept = host.slice(-(MAX_HOST_CHARS - 1));
  const dot = kept.indexOf('.');
  return `\u2026${dot > 0 ? kept.slice(dot) : kept}`;
}

const segmentsFor = (scores: BadgeScores | null): string[] =>
  scores
    ? [
        'Shipbadge',
        'agent-ready',
        `AI ${scores.ai} · Security ${scores.security}`,
        ...(scores.host ? [displayHost(scores.host)] : []),
      ]
    : ['Shipbadge', 'scan your site', ''];

/** Width in px, for the <img width=…> attribute of the embed snippet. */
export function badgeWidth(scores: BadgeScores | null): number {
  const parts = segmentsFor(scores).filter(Boolean);
  return parts.reduce((n, p) => n + textWidth(p), 0);
}

/** Accessible name: "Shipbadge · agent-ready · AI 92 · Security 97 · example.com" (the full host). */
export function badgeLabel(scores: BadgeScores | null): string {
  const parts = segmentsFor(scores).filter(Boolean);
  if (scores?.host) parts[parts.length - 1] = scores.host;
  return parts.join(' · ');
}

const COLORS = ['#101828', '#3ee0b0', '#16213a', '#0b1220'] as const;
const TEXT = ['#edf2f8', '#04120d', '#edf2f8', '#a9b6c9'] as const;
const NEUTRAL = ['#101828', '#5b6475'] as const;

/** The badge for a valid token (scores) or the neutral grey one (null). */
export function renderBadgeSvg(scores: BadgeScores | null): string {
  const parts = segmentsFor(scores).filter(Boolean);
  const colors = scores ? COLORS : NEUTRAL;
  const text = scores ? TEXT : (['#edf2f8', '#ffffff'] as const);
  const width = badgeWidth(scores);
  const label = escapeXml(badgeLabel(scores));

  let x = 0;
  const rects: string[] = [];
  const texts: string[] = [];
  parts.forEach((part, i) => {
    const w = textWidth(part);
    rects.push(`<rect x="${x}" width="${w}" height="${BADGE_HEIGHT}" fill="${colors[i]}"/>`);
    texts.push(
      `<text x="${x + w / 2}" y="15" fill="${text[i]}" text-anchor="middle">${escapeXml(part)}</text>`,
    );
    x += w;
  });

  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${BADGE_HEIGHT}" viewBox="0 0 ${width} ${BADGE_HEIGHT}" role="img" aria-label="${label}">` +
    `<title>${label}</title>` +
    `<clipPath id="r"><rect width="${width}" height="${BADGE_HEIGHT}" rx="4"/></clipPath>` +
    `<g clip-path="url(#r)">${rects.join('')}</g>` +
    `<g font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11" font-weight="600">${texts.join('')}</g>` +
    `</svg>`
  );
}
