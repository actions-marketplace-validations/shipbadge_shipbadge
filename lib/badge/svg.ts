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
}

const segmentsFor = (scores: BadgeScores | null): [string, string, string] =>
  scores
    ? ['Deploylens', 'agent-ready', `AI ${scores.ai} · Security ${scores.security}`]
    : ['Deploylens', 'scan your site', ''];

/** Width in px, for the <img width=…> attribute of the embed snippet. */
export function badgeWidth(scores: BadgeScores | null): number {
  const parts = segmentsFor(scores).filter(Boolean);
  return parts.reduce((n, p) => n + textWidth(p), 0);
}

/** Accessible name: "Deploylens · agent-ready · AI 92 · Security 97". */
export function badgeLabel(scores: BadgeScores | null): string {
  return segmentsFor(scores).filter(Boolean).join(' · ');
}

const COLORS = ['#101828', '#3ee0b0', '#16213a'] as const;
const TEXT = ['#edf2f8', '#04120d', '#edf2f8'] as const;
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
