/**
 * Markdown embed for the badge. Pure string rendering, so the result card and the tests build the
 * exact same text.
 */

/** Backslash-escape what could end the alt text early or start other Markdown syntax. */
export function escapeMarkdownText(s: string): string {
  return s.replace(/[\\[\]()]/g, '\\$&');
}

/** Percent-encode what would end or split a Markdown link destination. */
export function escapeMarkdownUrl(s: string): string {
  return s.replace(
    /[\s()[\]\\<>]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`,
  );
}

/** `[![alt](image)](link)`: the same alt text and link target as the HTML embed. */
export function badgeMarkdown(opts: { alt: string; imageUrl: string; linkUrl: string }): string {
  return `[![${escapeMarkdownText(opts.alt)}](${escapeMarkdownUrl(opts.imageUrl)})](${escapeMarkdownUrl(opts.linkUrl)})`;
}
