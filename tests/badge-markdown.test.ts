import { describe, expect, it } from 'vitest';
import { badgeMarkdown, escapeMarkdownText, escapeMarkdownUrl } from '@/lib/badge/markdown';
import { badgeMarkdownSnippet } from '@/components/AiReadinessCard';
import { SITE_URL } from '@/lib/site';

describe('badge Markdown embed', () => {
  it('uses the same image, link and alt text as the HTML snippet', () => {
    expect(badgeMarkdownSnippet('abc.def')).toBe(
      `[![Shipbadge agent-ready badge](${SITE_URL}/badge/abc.def.svg)](${SITE_URL}/badge/abc.def)`,
    );
  });

  it('escapes brackets, parentheses and backslashes in the alt text', () => {
    expect(escapeMarkdownText('a [b] (c) \\d')).toBe('a \\[b\\] \\(c\\) \\\\d');
  });

  it('percent-encodes characters that would end or split a link destination', () => {
    expect(escapeMarkdownUrl('https://x.test/a b)(c]\\<>')).toBe(
      'https://x.test/a%20b%29%28c%5D%5C%3C%3E',
    );
  });

  it('keeps a hostile alt and url inside one image-in-link construct', () => {
    const md = badgeMarkdown({
      alt: '](https://evil.test) [x',
      imageUrl: 'https://a.test/i.svg) ![y](https://evil.test',
      linkUrl: 'https://a.test/l)(',
    });
    expect(md).toBe(
      '[![\\]\\(https://evil.test\\) \\[x](https://a.test/i.svg%29%20!%5By%5D%28https://evil.test)](https://a.test/l%29%28)',
    );
  });
});
