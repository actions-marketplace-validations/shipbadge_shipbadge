import { describe, expect, it } from 'vitest';
import { shareOnXText, shareOnXUrl } from '@/lib/shareOnX';

describe('Share on X', () => {
  it('says both scores when both exist', () => {
    expect(shareOnXText({ security: 97, ai: 100 })).toBe(
      'My site scored 97/100 for security and 100/100 for AI-readiness on @shipbadge',
    );
  });

  it('leaves the AI part out when it is missing or not a finite number', () => {
    for (const ai of [undefined, null, NaN, Infinity, -Infinity, 'n/a', '92', {}]) {
      const text = shareOnXText({ security: 97, ai });
      expect(text).toBe('My site scored 97/100 for security on @shipbadge');
      expect(text).not.toMatch(/undefined|null|NaN|n\/a|AI/);
    }
  });

  it('never prints a broken security score either', () => {
    for (const security of [undefined, null, NaN, 'x']) {
      const text = shareOnXText({ security, ai: 90 });
      expect(text).toBe('I scanned my site on @shipbadge');
    }
  });

  it('rounds and clamps scores', () => {
    expect(shareOnXText({ security: 96.6, ai: 150 })).toContain('97/100 for security and 100/100');
    expect(shareOnXText({ security: -4 })).toContain('0/100 for security');
  });

  it('builds the compose link with encoded text and url, and no hostname', () => {
    const shareUrl = 'https://shipbadge.com/r/AbCdEf?a=b&c=d';
    const link = new URL(shareOnXUrl({ security: 97, ai: 100, shareUrl }));
    expect(`${link.origin}${link.pathname}`).toBe('https://x.com/intent/post');
    expect(link.searchParams.get('url')).toBe(shareUrl);
    expect(link.searchParams.get('text')).toBe(
      'My site scored 97/100 for security and 100/100 for AI-readiness on @shipbadge',
    );
    expect(link.search).not.toContain(' ');
    expect(link.search).toContain('%40shipbadge');
  });
});
