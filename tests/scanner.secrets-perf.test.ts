import { describe, it, expect } from 'vitest';
import { scanTextForSecrets } from '../lib/scanner/rules/secrets';
import { sanitizeEvidenceText } from '../lib/scanner/redact';
import { extractSourceMapUrls } from '../lib/scanner/sourceMaps';
import { FAKE, fakeJwt } from './helpers/secretFixtures.js';

const MB = 1024 * 1024;
const BUDGET_MS = 3000; // generous: a linear scan of 1.5 MB takes tens of milliseconds
const timed = <T>(fn: () => T): { result: T; ms: number } => {
  const t = performance.now();
  const result = fn();
  return { result, ms: performance.now() - t };
};

/** Minified-looking bundle of about `bytes` with real keys planted in it. */
function bundle(bytes: number, planted: string[]): string {
  const filler =
    'function a(b,c){return b?c+1:c-1}var d={e:1,f:"gh",i:[1,2,3]};!function(){try{window.x=d.e}catch(e){}}();';
  const parts: string[] = [];
  let size = 0;
  let i = 0;
  while (size < bytes) {
    const chunk = i === 40 ? planted.map((p) => `;var k${i}="${p}";`).join('') : filler;
    parts.push(chunk);
    size += chunk.length;
    i += 1;
  }
  return parts.join('') + planted.map((p) => `;var tail="${p}";`).join('');
}

describe('secrets scan on very large bundles', () => {
  it('scans a 1.5 MB minified bundle quickly and still finds planted keys', () => {
    const planted = [FAKE.stripeLive, FAKE.openaiProject, fakeJwt('service_role')];
    const body = bundle(1.5 * MB, planted);
    expect(body.length).toBeGreaterThan(1.5 * MB);
    const { result, ms } = timed(() => scanTextForSecrets(body, 'https://t.test/app.js'));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(result.map((f) => f.title).sort()).toEqual([
      'OpenAI API Key',
      'Stripe Live Secret Key',
      'Supabase service_role JWT',
    ]);
    for (const p of planted) expect(JSON.stringify(result)).not.toContain(p);
  });

  const hostile: Array<{ label: string; body: () => string }> = [
    {
      label: '"eyJ" repeated (JWT start at every offset)',
      body: () => 'eyJ'.repeat(Math.floor((1.5 * MB) / 3)),
    },
    {
      label: 'eyJ followed by a 1.5 MB base64url run with no dots',
      body: () => `eyJ${'a'.repeat(1.5 * MB)}`,
    },
    { label: '1.5 MB base64url run', body: () => 'A'.repeat(1.5 * MB) },
    {
      label: 'many JWT-like tokens with long first segments and no dots',
      body: () => `eyJ${'a'.repeat(2000)} `.repeat(700),
    },
    { label: 'many dotted fragments', body: () => 'eyJabcde.'.repeat(Math.floor((1.5 * MB) / 9)) },
    {
      label: 'sk- prefixes just under the length limit',
      body: () => `sk-${'a'.repeat(19)} `.repeat(Math.floor((1.5 * MB) / 23)),
    },
    { label: 'one huge sk- token ending in a hyphen', body: () => `sk-${'a'.repeat(1.5 * MB)}-` },
    {
      label: 'sk-proj- prefixes with underscores',
      body: () => `sk-proj-${'a_'.repeat(30)} `.repeat(Math.floor((1.5 * MB) / 70)),
    },
    {
      label: 'aws_secret_access_key followed by whitespace',
      body: () => `aws_secret_access_key${' '.repeat(1000)}`.repeat(1400),
    },
    {
      label: 'apikey=" followed by long unterminated values',
      body: () => `apikey="${'a'.repeat(100_000)}`.repeat(15),
    },
    {
      label: 'repeated api_key= fragments',
      body: () => 'api_key='.repeat(Math.floor((1.5 * MB) / 8)),
    },
    {
      label: 'repeated secret_key:"" fragments',
      body: () => `secret-key : '`.repeat(Math.floor((1.5 * MB) / 14)),
    },
    {
      label: 'ghp_ / github_pat_ prefixes',
      body: () =>
        `ghp_${'a'.repeat(35)} github_pat_${'b'.repeat(21)} `.repeat(Math.floor((1.5 * MB) / 75)),
    },
    {
      label: 'BEGIN PRIVATE KEY headers',
      body: () => '-----BEGIN RSA PRIVATE KEY-----'.repeat(Math.floor((1.5 * MB) / 31)),
    },
  ];

  for (const c of hostile) {
    it(`stays fast on: ${c.label}`, () => {
      const body = c.body();
      const { ms } = timed(() => scanTextForSecrets(body, 'https://t.test/x.js'));
      expect(ms).toBeLessThan(BUDGET_MS);
    });
  }

  it('sanitizeEvidenceText stays fast on hostile input (input is capped)', () => {
    const inputs = [
      'key='.repeat(1_000_000),
      `${'a'.repeat(5 * MB)}=x`,
      `auth${'_'.repeat(5 * MB)}`,
      `http://${'a:'.repeat(1_000_000)}`,
      `Bearer ${'a'.repeat(5 * MB)}`,
      `${'eyJ'.repeat(1_000_000)}`,
    ];
    for (const input of inputs) {
      const { ms } = timed(() => sanitizeEvidenceText(input, 500));
      expect(ms).toBeLessThan(BUDGET_MS);
    }
  });

  it('extractSourceMapUrls stays fast on a huge file and caps the references it returns', () => {
    const body =
      '//#'.repeat(500_000) +
      '\n//# sourceMappingURL=a.map\n//# sourceMappingURL=b.map\n//# sourceMappingURL=c.map\n//# sourceMappingURL=d.map';
    const { result, ms } = timed(() => extractSourceMapUrls(body, 'https://t.test/app.js'));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(result).toEqual([
      'https://t.test/a.map',
      'https://t.test/b.map',
      'https://t.test/c.map',
    ]);
  });
});
