/**
 * Secret-named public env variables with a real value in the page's own payloads (__NEXT_DATA__
 * and React Server Component flight data). Values are made up at runtime; none is a credential.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PUBLIC_ENV_RULE, scanPublicEnvNames } from '../lib/scanner/rules/publicEnv';
import { scanTextForSecrets } from '../lib/scanner/rules/secrets';
import { sanitizeSharedReport, SECRET_HIDDEN_EVIDENCE } from '../lib/ui/sharedReport';
import { buildMockScanReport } from '../lib/ui/mockScanReport';
import { buildAiFixPrompt } from '../lib/ui/fixPrompt';
import { reportToJson, reportToMarkdown } from '../lib/ui/exportReport';
import { FAKE, fakeJwt } from './helpers/secretFixtures.js';

const U = 'https://app.test/';

/** A deterministic random-looking value of `n` base64url characters. */
const val = (seed: string, n = 40): string => {
  let out = '';
  for (let i = 0; out.length < n; i++) {
    out += createHash('sha256').update(`${seed}:${i}`).digest('base64url');
  }
  return out.slice(0, n).replace(/[-_]/g, 'q');
};

const nextData = (o: unknown) =>
  `<html><body><script id="__NEXT_DATA__" type="application/json">${JSON.stringify(o)}</script></body></html>`;

/** Flight rows split across pushes, the way Next streams them. */
const flight = (rows: string[], chunk = 1) => {
  const text = rows.join('\n') + '\n';
  const pushes: string[] = [];
  const size = Math.ceil(text.length / chunk);
  for (let i = 0; i < text.length; i += size) {
    pushes.push(
      `<script>self.__next_f.push([1,${JSON.stringify(text.slice(i, i + size))}])</script>`,
    );
  }
  return `<html><body><script>(self.__next_f=self.__next_f||[]).push([0])</script>${pushes.join('')}</body></html>`;
};
const row = (id: string, o: unknown) => `${id}:${JSON.stringify(o)}`;

const names = (html: string) =>
  scanPublicEnvNames(html, U).map((f) => /Name: (\w+)/.exec(f.evidence)![1]);

describe('secret-named public env variables: what fires', () => {
  it('reads real properties of the __NEXT_DATA__ script', () => {
    const v = val('a');
    const html = nextData({
      props: { pageProps: { env: { NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY: v } } },
    });
    const [f, ...rest] = scanPublicEnvNames(html, U);
    expect(rest).toEqual([]);
    expect(f).toMatchObject({
      severity: 'high',
      category: 'secret',
      ruleId: PUBLIC_ENV_RULE.ruleId,
      location: U,
    });
    expect(f.evidence).toContain('Name: NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY');
    expect(f.remediation).toMatch(/Rename it without the public prefix/);
    expect(f.remediation).toMatch(/rotate/i);
    expect(f.description).toMatch(/cannot see names the bundler already inlined/);
    expect(f.description).not.toContain('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY'); // the name is evidence only
  });

  it('covers every public prefix and every secret part, and nothing else', () => {
    const fired = [
      'NEXT_PUBLIC_STRIPE_SECRET_KEY',
      'VITE_JWT_SECRET',
      'REACT_APP_PRIVATE_KEY',
      'PUBLIC_DB_PASSWORD',
      'EXPO_PUBLIC_DATABASE_URL',
      'NUXT_PUBLIC_OPENAI_API_KEY',
      'GATSBY_ANTHROPIC_API_KEY',
      'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
      'VITE_OPENROUTER_API_KEY',
      'VITE_RESEND_API_KEY',
      'VITE_SENDGRID_API_KEY',
    ];
    // at most five findings come back from one page, so check them in groups
    const got: string[] = [];
    for (let i = 0; i < fired.length; i += 4) {
      const o = Object.fromEntries(fired.slice(i, i + 4).map((n) => [n, val(n)]));
      got.push(...names(nextData(o)));
    }
    expect(got.sort()).toEqual([...fired].sort());
  });

  it('reads RSC flight data with escaped quotes, split across pushes', () => {
    const v = val('rsc');
    const html = flight(
      [
        row('0', ['$', 'div', null, { children: 'hello' }]),
        row('1a', ['$', '$L2', null, { env: { VITE_OPENAI_API_KEY: v, other: 'x' } }]),
      ],
      4,
    );
    expect(names(html)).toEqual(['VITE_OPENAI_API_KEY']);
    // in one push, the raw source really has the escaped form
    const whole = flight([row('1a', ['$', 'x', null, { VITE_OPENAI_API_KEY: val('rsc') }])]);
    expect(whole).toContain('\\"VITE_OPENAI_API_KEY\\":\\"');
    expect(names(whole)).toEqual(['VITE_OPENAI_API_KEY']);
  });

  it('flags a database URL with credentials but not a plain web address', () => {
    const html = nextData({
      NEXT_PUBLIC_DATABASE_URL: `postgres://app:${val('pw', 20)}@db.internal/prod`,
      PUBLIC_PASSWORD_RESET_URL: 'https://app.test/reset-password',
      VITE_SECRET_PAGE: '/settings/secret-page',
    });
    expect(names(html)).toEqual(['NEXT_PUBLIC_DATABASE_URL']);
  });

  it('shows the name and a redacted preview, never the value', () => {
    const long = val('long', 48);
    const mid = val('mid', 18);
    const short = val('short', 12);
    const found = scanPublicEnvNames(
      nextData({ NEXT_PUBLIC_API_SECRET: long, VITE_ADMIN_PASSWORD: short, VITE_JWT_SECRET: mid }),
      U,
    );
    expect(found).toHaveLength(3);
    const dump = JSON.stringify(found);
    for (const v of [long, mid, short]) {
      expect(dump).not.toContain(v);
      expect(dump).not.toContain(v.slice(4, -4));
    }
    const ev = (name: string) => found.find((f) => f.evidence.includes(name))!.evidence;
    expect(ev('NEXT_PUBLIC_API_SECRET')).toBe(
      `Name: NEXT_PUBLIC_API_SECRET. Redacted preview: ${long.slice(0, 4)}…${long.slice(-4)}`,
    );
    expect(ev('VITE_JWT_SECRET')).toBe(
      `Name: VITE_JWT_SECRET. Redacted preview: ${mid.slice(0, 2)}…${mid.slice(-2)}`,
    );
    expect(ev('VITE_ADMIN_PASSWORD')).toBe(
      'Name: VITE_ADMIN_PASSWORD. Redacted preview: [REDACTED]',
    );
  });
});

describe('secret-named public env variables: what must not fire', () => {
  const secretName = 'NEXT_PUBLIC_OPENAI_API_KEY';
  const none = (o: unknown) => expect(scanPublicEnvNames(nextData(o), U)).toEqual([]);

  it('ignores empty, boolean, short and placeholder values', () => {
    for (const value of [
      '',
      'true',
      'false',
      'null',
      'undefined',
      'short',
      '1234567',
      'example',
      'your_api_key_here',
      'your-key-goes-here',
      'xxxxxxxxxxxxxxxx',
      'changeme-please',
      'change_me_now',
      '<your key>',
      '<key>',
      '${OPENAI_API_KEY}',
      'process.env.OPENAI_API_KEY',
      'import.meta.env.VITE_KEY',
      'sk-...',
      'sk-xxxxxxxxxxxxxxxxxxxxxxxx',
      'OPENAI_API_KEY',
      'REDACTED_VALUE_HERE',
      'two words here',
    ]) {
      none({ [secretName]: value });
    }
    none({ [secretName]: true, VITE_X_SECRET: 12345678, VITE_Y_SECRET: null });
  });

  it('ignores $-references used by React Server Components', () => {
    for (const ref of ['$undefined', '$L12', '$@3', '$Sreact.fragment', '$1a2b3c4d5e']) {
      none({ [secretName]: ref });
    }
    // a hash that starts with $ but has more of them is a value
    expect(
      scanPublicEnvNames(nextData({ VITE_ADMIN_PASSWORD: `$2b$10$${val('h', 40)}` }), U),
    ).toHaveLength(1);
  });

  it('ignores values that are public by design, even under a secret-sounding name', () => {
    const anon = fakeJwt('anon');
    const sentry = `https://${'a1b2c3d4'.repeat(4)}@o4500.ingest.sentry.io/4506`;
    for (const value of [
      FAKE.stripePublishable,
      FAKE.stripePublishableTest,
      FAKE.stripeTest,
      anon,
      `sb_publishable_${val('sb', 24)}`,
      `AIza${val('fb', 35)}`,
      `6L${val('rc', 38)}`,
      `0x4AAAAAAA${val('ts', 20)}`,
      sentry,
      `phc_${val('ph', 40)}`,
      `client-${val('cl', 44)}`,
    ]) {
      none({ NEXT_PUBLIC_SECRET_THING: value });
    }
  });

  it('ignores names that are not clearly secret, or have no public prefix', () => {
    const v = val('n');
    none({
      NEXT_PUBLIC_API_KEY: v,
      NEXT_PUBLIC_ANALYTICS_TOKEN: v,
      VITE_SUPABASE_ANON_KEY: v,
      NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY: v,
      NEXT_PUBLIC_MAPS_API_KEY: v,
      OPENAI_API_KEY: v,
      SECRET_KEY: v,
      NEXT_PUBLIC_secret_key: v,
      next_public_openai_api_key: v,
      MY_NEXT_PUBLIC_SECRET_KEY: v,
      NEXT_PUBLIC_SECRETARY: v,
      NEXT_PUBLIC_OPENAI_API_KEYS: v,
    });
  });

  it('ignores descriptive names that end in a label word', () => {
    const v = val('d');
    none({
      NEXT_PUBLIC_PASSWORD_MIN_LENGTH: v,
      NEXT_PUBLIC_SECRET_LABEL: v,
      VITE_OPENAI_API_KEY_NAME: v,
      VITE_PASSWORD_PLACEHOLDER: v,
      VITE_SECRET_ENABLED: v,
    });
  });

  it('ignores a name that is only mentioned in text: prose, code samples, example .env pages', () => {
    const v = val('doc');
    const html = flight([
      row('0', [
        '$',
        'pre',
        null,
        { children: `NEXT_PUBLIC_OPENAI_API_KEY=${v}\nVITE_JWT_SECRET=${v}` },
      ]),
      // JSON shown as a code sample: the whole object is one string
      row('1', ['$', 'code', null, { children: `{"NEXT_PUBLIC_OPENAI_API_KEY":"${v}"}` }]),
      row('2', ['$', 'p', null, { children: `Set NEXT_PUBLIC_OPENAI_API_KEY to "${v}" in .env` }]),
    ]);
    expect(scanPublicEnvNames(html, U)).toEqual([]);
    // plain markup is not a payload either
    expect(
      scanPublicEnvNames(
        `<pre>NEXT_PUBLIC_OPENAI_API_KEY="${v}"</pre><script>var a={"NEXT_PUBLIC_OPENAI_API_KEY":"${v}"}</script>`,
        U,
      ),
    ).toEqual([]);
    // text rows are not JSON
    expect(
      scanPublicEnvNames(flight([`3:T40,{"NEXT_PUBLIC_OPENAI_API_KEY":"${v}"}`, `4:I["x"]`]), U),
    ).toEqual([]);
  });

  it('survives broken payloads', () => {
    expect(scanPublicEnvNames('', U)).toEqual([]);
    expect(
      scanPublicEnvNames(
        '<script id="__NEXT_DATA__">{"a":</script><script>self.__next_f.push([1,"x</script>',
        U,
      ),
    ).toEqual([]);
    expect(scanPublicEnvNames('<script id="__NEXT_DATA__">', U)).toEqual([]);
  });
});

describe('no double reporting', () => {
  it('skips a value another secret rule already reported, in the same body or an earlier one', () => {
    const key = FAKE.openaiProject;
    const html = nextData({ NEXT_PUBLIC_OPENAI_API_KEY: key });
    const reported = new Set<string>();
    const generic = scanTextForSecrets(html, U, reported);
    expect(generic.length).toBeGreaterThan(0);
    expect(scanPublicEnvNames(html, U, reported)).toEqual([]);

    // a script elsewhere reported it
    const fromScript = new Set<string>();
    scanTextForSecrets(`const k="${key}"`, 'https://app.test/app.js', fromScript);
    expect(scanPublicEnvNames(html, U, fromScript)).toEqual([]);

    // a value no other rule saw is reported once, even when it appears twice
    const other = val('only-here');
    const twice = nextData({ a: { VITE_JWT_SECRET: other }, b: { VITE_JWT_SECRET: other } });
    expect(scanPublicEnvNames(twice, U, new Set())).toHaveLength(1);
  });
});

describe('bounds and timing', () => {
  const MB = 1024 * 1024;
  const timed = <T>(fn: () => T) => {
    const t = performance.now();
    const result = fn();
    return { result, ms: performance.now() - t };
  };

  it('caps the number of findings', () => {
    const o = Object.fromEntries(
      Array.from({ length: 50 }, (_, i) => [`VITE_X${i}_SECRET`, val(`k${i}`)]),
    );
    expect(scanPublicEnvNames(nextData(o), U)).toHaveLength(5);
  });

  const hostile: Array<{ label: string; body: () => string }> = [
    {
      label: '1.5 MB of "__NEXT_DATA__" mentions',
      body: () => '__NEXT_DATA__ '.repeat((1.5 * MB) / 14),
    },
    {
      label: 'thousands of unterminated pushes',
      body: () => 'self.__next_f.push([1,"'.repeat(60_000),
    },
    {
      label: 'many tiny valid pushes',
      body: () => '<script>self.__next_f.push([1,"1:[1]\\n"])</script>'.repeat(30_000),
    },
    {
      label: 'one flight row of 1.4 MB with no newline',
      body: () =>
        `<script>self.__next_f.push([1,${JSON.stringify(`1:[${'"a",'.repeat(350_000)}1]`)}])</script>`,
    },
    {
      label: 'a deeply nested array in __NEXT_DATA__',
      body: () =>
        `<script id="__NEXT_DATA__">${'['.repeat(400_000)}${']'.repeat(400_000)}</script>`,
    },
    {
      label: 'a 1.5 MB object full of near-miss names',
      body: () =>
        `<script id="__NEXT_DATA__">{${Array.from({ length: 30_000 }, (_, i) => `"NEXT_PUBLIC_${'SECRE'.repeat(8)}_${i}":"v"`).join(',')}}</script>`,
    },
    {
      label: 'long underscore and uppercase runs as names',
      body: () =>
        `<script id="__NEXT_DATA__">{"NEXT_PUBLIC_${'A_'.repeat(700_000)}SECRET":"${'z'.repeat(20)}"}</script>`,
    },
    { label: '1.5 MB of "<script"', body: () => '<script'.repeat((1.5 * MB) / 7) },
  ];
  for (const { label, body } of hostile) {
    it(`stays fast on: ${label}`, () => {
      const html = body();
      const { ms } = timed(() => scanPublicEnvNames(html, U));
      expect(ms).toBeLessThan(3000);
    });
  }

  it('scans a 1.5 MB page with a real payload quickly and still finds the planted name', () => {
    const v = val('planted');
    const filler = Array.from({ length: 20_000 }, (_, i) => ({
      id: i,
      label: `item ${i}`,
      on: true,
    }));
    const html = nextData({ props: { items: filler, env: { VITE_ADMIN_PASSWORD: v } } });
    expect(html.length).toBeGreaterThan(0.5 * MB);
    const { result, ms } = timed(() => scanPublicEnvNames(html, U));
    expect(ms).toBeLessThan(3000);
    expect(result).toHaveLength(1);
  });
});

describe('the raw value appears nowhere', () => {
  it('not in the report, its exports or the AI fix prompt', () => {
    const v = val('everywhere', 44);
    const report = buildMockScanReport(U);
    report.findings = scanPublicEnvNames(nextData({ NEXT_PUBLIC_API_SECRET: v }), U);
    expect(report.findings).toHaveLength(1);
    for (const text of [
      JSON.stringify(report),
      reportToJson(report),
      reportToMarkdown(report),
      buildAiFixPrompt(report),
    ]) {
      expect(text).not.toContain(v);
      expect(text).not.toContain(v.slice(4, -4));
    }
  });
});

describe('treated as a secret in shared reports', () => {
  it('a shared report strips the location and the preview', () => {
    const v = val('share', 40);
    const [finding] = scanPublicEnvNames(
      nextData({ NEXT_PUBLIC_API_SECRET: v }),
      `${U}?token=abc123`,
    );
    expect(finding.location).toContain('token=abc123');
    const report = buildMockScanReport(U);
    report.findings = [finding];
    const shared = sanitizeSharedReport(report);
    const [out] = shared.findings;
    expect(out.location).toBeUndefined();
    expect(out.evidence).toBe(SECRET_HIDDEN_EVIDENCE);
    expect(JSON.stringify(shared)).not.toMatch(
      new RegExp(`${v.slice(0, 4)}…|abc123|NEXT_PUBLIC_API_SECRET`),
    );
    expect(JSON.stringify(finding)).not.toContain(v); // in no field, shared or not
  });
});
