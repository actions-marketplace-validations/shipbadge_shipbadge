import { describe, expect, it } from 'vitest';
import { GET } from '@/app/og.png/route';
import { OG_IMAGE_ALT, OG_IMAGE_PATH, pageMetadata } from '@/lib/seo';

describe('/og.png', () => {
  it('is a 1200x630 PNG well under 300 KB', async () => {
    const res = await GET();
    expect(res.headers.get('content-type')).toBe('image/png');
    const png = Buffer.from(await res.arrayBuffer());
    expect(png.subarray(1, 4).toString()).toBe('PNG');
    expect(png.readUInt32BE(16)).toBe(1200);
    expect(png.readUInt32BE(20)).toBe(630);
    expect(png.length).toBeLessThan(300 * 1024);
  });

  it('has alt text that says it is a preview with example numbers, on Open Graph and X cards', () => {
    expect(OG_IMAGE_ALT).toMatch(/preview/i);
    expect(OG_IMAGE_ALT).toMatch(/example/i);
    const m = pageMetadata({ description: 'd', path: '/' });
    expect(m.openGraph?.images).toEqual([
      { url: OG_IMAGE_PATH, width: 1200, height: 630, alt: OG_IMAGE_ALT },
    ]);
    expect(m.twitter?.images).toEqual([{ url: OG_IMAGE_PATH, alt: OG_IMAGE_ALT }]);
  });
});
