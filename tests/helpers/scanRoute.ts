import { resetBurst } from '../../lib/server/burst';
import { resetRefusals } from '../../lib/server/refusal';
import { setScanDbForTests } from '../../lib/server/db';
import { FakeScanDb } from './fakeScanDb';

let counter = 0;
let hostCounter = 0;

/** A different site every call, so a test is not answered from the report cache. */
export function uniqueSite(): string {
  hostCounter += 1;
  return `site-${hostCounter}.test`;
}

/** A fresh viewer address per call, so tests don't share a quota bucket unless they mean to. */
export function freshIp(): string {
  counter += 1;
  return `198.51.100.${(counter % 250) + 1}:${40000 + counter}`;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test helper: callers assert on arbitrary JSON
type Json = Record<string, any>;

export interface ScanCall {
  status: number;
  body: Json;
  text: string;
  headers: Headers;
}

/** Call the scan route handler directly with a Request. `raw` sends the string as-is. */
export async function callScan(
  payload: unknown,
  opts: { headers?: Record<string, string>; raw?: boolean; viewer?: string | null } = {},
): Promise<ScanCall> {
  const { POST } = await import('../../app/api/scan/route');
  const headers = new Headers({ 'content-type': 'application/json', ...opts.headers });
  if (opts.viewer !== null && !headers.has('cloudfront-viewer-address')) {
    headers.set('cloudfront-viewer-address', opts.viewer ?? freshIp());
  }
  const res = await POST(
    new Request('http://localhost/api/scan', {
      method: 'POST',
      headers,
      body: opts.raw ? String(payload) : JSON.stringify(payload),
    }),
  );
  const text = await res.text();
  let body: Json = {};
  try {
    body = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: res.status, body, text, headers: res.headers };
}

/** Fresh fake database and burst limiter for a test; returns the fake so tests can inspect or break it. */
export function resetQuota(): FakeScanDb {
  const db = new FakeScanDb();
  setScanDbForTests(db);
  resetBurst();
  resetRefusals();
  return db;
}
