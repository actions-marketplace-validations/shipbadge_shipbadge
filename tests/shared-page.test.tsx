import { randomBytes } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import SharedReportPage, { generateMetadata } from '../app/r/[id]/page';
import { GET as ogImage } from '../app/r/[id]/opengraph-image/route';
import { resetQuota } from './helpers/scanRoute';
import { unavailable } from './helpers/fakeScanDb';
import { buildMockScanReport } from '../lib/ui/mockScanReport';
import { SITE_URL } from '../lib/site';
import type { FakeScanDb } from './helpers/fakeScanDb';

const ID = randomBytes(16).toString('base64url');
let db: FakeScanDb;

function seed(id = ID, expiresInMs = 30 * 86_400_000) {
  db.shared.set(id, {
    host: 'example.com',
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + expiresInMs).toISOString(),
    report: buildMockScanReport('https://example.com/'),
  });
}
const params = (id: string) => ({ params: Promise.resolve({ id }) });

beforeEach(() => {
  db = resetQuota();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe('/r/[id] metadata', () => {
  it('is noindex, canonical to itself, and points its social image at the per-share route', async () => {
    seed();
    const meta = await generateMetadata(params(ID));
    expect(meta.robots).toEqual({ index: false, follow: false });
    expect(meta.alternates?.canonical).toBe(`${SITE_URL}/r/${ID}`);
    const og = meta.openGraph as { images: { url: string }[]; url: string };
    expect(og.url).toBe(`${SITE_URL}/r/${ID}`);
    expect(og.images[0].url).toBe(`/r/${ID}/opengraph-image`);
    expect(JSON.stringify(meta.title)).toContain('example.com');
  });

  it('an unknown id is noindex with a plain title and no canonical', async () => {
    const meta = await generateMetadata(params('A'.repeat(22)));
    expect(meta.robots).toEqual({ index: false, follow: false });
    expect(meta.alternates).toBeUndefined();
  });
});

describe('/r/[id] page', () => {
  it('renders for a live share', async () => {
    seed();
    const el = await SharedReportPage(params(ID));
    expect(el).toBeTruthy();
    expect(db.calls.shareGet).toContain(ID);
  });

  it.each([
    ['unknown', 'B'.repeat(22)],
    ['malformed', 'not-an-id'],
  ])('%s id is a 404 (notFound)', async (_n, id) => {
    await expect(SharedReportPage(params(id))).rejects.toMatchObject({
      digest: expect.stringContaining('404'),
    });
  });

  it('an expired share is a 404', async () => {
    seed(ID, -1000);
    await expect(SharedReportPage(params(ID))).rejects.toMatchObject({
      digest: expect.stringContaining('404'),
    });
  });

  it('a database failure is an error (never a cached 200 page): the error boundary answers', async () => {
    db.failWith = unavailable();
    await expect(SharedReportPage(params(ID))).rejects.toThrow(/unavailable/);
  });
});

describe('/r/[id]/opengraph-image', () => {
  it('returns a cacheable PNG for a live share', async () => {
    seed();
    const res = await ogImage(new Request('http://localhost/'), params(ID));
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('image/png');
    expect(res.headers.get('cache-control')).toMatch(/s-maxage=86400/);
    const bytes = new Uint8Array(await res.arrayBuffer());
    expect(Array.from(bytes.slice(1, 4))).toEqual([0x50, 0x4e, 0x47]);
  });

  it('is 404 for an unknown or expired id, and uncached 503 when the database is down', async () => {
    const miss = await ogImage(new Request('http://localhost/'), params('C'.repeat(22)));
    expect(miss.status).toBe(404);
    seed(ID, -1000);
    expect((await ogImage(new Request('http://localhost/'), params(ID))).status).toBe(404);
    db.failWith = unavailable();
    const down = await ogImage(new Request('http://localhost/'), params(ID));
    expect(down.status).toBe(503);
    expect(down.headers.get('cache-control')).toBe('no-store');
  });
});

describe('/r/[id]/opengraph-image details', () => {
  it('ignores the query string by redirecting to the bare path (one cache entry per id)', async () => {
    seed();
    const res = await ogImage(
      new Request(`http://localhost/r/${ID}/opengraph-image?x=1&y=2`),
      params(ID),
    );
    expect(res.status).toBe(308);
    expect(res.headers.get('location')).toBe(`http://localhost/r/${ID}/opengraph-image`);
  });

  it("is never cached past the share's own expiry", async () => {
    seed(ID, 120_000); // expires in two minutes
    const res = await ogImage(new Request('http://localhost/'), params(ID));
    const cc = res.headers.get('cache-control')!;
    expect(Number(/s-maxage=(\d+)/.exec(cc)![1])).toBeLessThanOrEqual(120);
    expect(Number(/max-age=(\d+)/.exec(cc)![1])).toBeLessThanOrEqual(120);
  });

  it('renders a very long host without failing', async () => {
    const r = buildMockScanReport('https://example.com/');
    r.meta.targetUrl = `https://${'a'.repeat(60)}.${'b'.repeat(60)}.example.com/`;
    db.shared.set(ID, {
      host: 'example.com',
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 1e9).toISOString(),
      report: r,
    });
    expect((await ogImage(new Request('http://localhost/'), params(ID))).status).toBe(200);
  });
});
