/**
 * Secret-named public env variables with a real value in the page's own payloads (__NEXT_DATA__
 * and React Server Component flight data). Values are made up at runtime; none is a credential.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PUBLIC_ENV_RULE, scanPublicEnvNames } from '../lib/scanner/rules/publicEnv';
import { scanTextForSecrets, type WeakNotes } from '../lib/scanner/rules/secrets';
import { sanitizeSharedReport, SECRET_HIDDEN_EVIDENCE } from '../lib/ui/sharedReport';
import { buildMockScanReport } from '../lib/ui/mockScanReport';
import { scoreFromFindings } from '../lib/scanner/scoring';
import { badgeBlockers } from '../lib/badge/eligibility';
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

const dbUrl = (host = 'db.prod-cluster.eu-west-1.rds.amazonaws.com') =>
  `postgres://app:${val('pw', 20)}@${host}:5432/prod`;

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
      const o = Object.fromEntries(
        fired.slice(i, i + 4).map((n) => [n, n.endsWith('DATABASE_URL') ? dbUrl() : val(n)]),
      );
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
      NEXT_PUBLIC_DATABASE_URL: dbUrl(),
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
      sentry,
      `phc_${val('ph', 40)}`,
      `client-${val('cl', 44)}`,
    ]) {
      none({ NEXT_PUBLIC_SECRET: value });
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

/* ---------- review round: names, values, severities ---------- */

describe('review 1: site-key shaped values under a secret name still fire', () => {
  it('a 0x private key and a 40-char recaptcha-shaped secret are reported', () => {
    const hex = `0x${'a1b2c3d4e5f60718'.repeat(4)}`;
    const rc = `6L${val('rc', 38)}`;
    const got = scanPublicEnvNames(
      nextData({ NEXT_PUBLIC_PRIVATE_KEY: hex, NEXT_PUBLIC_RECAPTCHA_SECRET: rc }),
      U,
    );
    expect(got.map((f) => f.severity)).toEqual(['high', 'high']);
    expect(JSON.stringify(got)).not.toContain(hex);
  });

  it('names that end in SITE_KEY, PUBLISHABLE_KEY or ANON_KEY never fire', () => {
    const v = val('sk', 40);
    expect(
      scanPublicEnvNames(
        nextData({
          NEXT_PUBLIC_RECAPTCHA_SITE_KEY: `6L${v.slice(0, 38)}`,
          NEXT_PUBLIC_TURNSTILE_SITE_KEY: `0x4${v}`,
          NEXT_PUBLIC_SECRET_SITE_KEY: v,
          VITE_STRIPE_PUBLISHABLE_KEY: v,
          VITE_SECRET_PUBLISHABLE_KEY: v,
          VITE_SUPABASE_ANON_KEY: v,
          VITE_SERVICE_ROLE_ANON_KEY: v,
        }),
        U,
      ),
    ).toEqual([]);
  });
});

describe('review 2: ends-with names, value kinds and the low tier', () => {
  const fires = (o: Record<string, string>) => scanPublicEnvNames(nextData(o), U);

  it('does not fire on the listed look-alikes', () => {
    expect(
      fires({
        NEXT_PUBLIC_PASSWORD_LOGIN: 'disabled',
        NEXT_PUBLIC_PASSWORD_REGEX: '^(?=.*[A-Z])(?=.*\\d).{8,}$',
        NEXT_PUBLIC_PASSWORD_RESET_EMAIL: 'support@acme.com',
        NEXT_PUBLIC_PASSWORD_RESET_ROUTE: 'reset-password',
        NEXT_PUBLIC_PASSWORD_PROVIDER: 'credentials',
        NEXT_PUBLIC_SECRET_SANTA_DATE: '2026-12-24',
        NEXT_PUBLIC_DATABASE_URL: 'postgresql://postgres:postgres@localhost:5432/mydb',
      }),
    ).toEqual([]);
  });

  it('the secret word must end the name; _KEY, _VALUE, _TOKEN and digits may follow', () => {
    const ok = [
      'VITE_JWT_SECRET',
      'VITE_JWT_SECRET_KEY',
      'VITE_CLIENT_SECRET_VALUE',
      'VITE_API_SECRET_TOKEN',
      'VITE_API_SECRET_2',
      'VITE_API_SECRET2',
      'VITE_SUPABASE_SERVICE_ROLE_KEY',
      'VITE_SUPABASE_SERVICE_ROLE',
      'VITE_ADMIN_PASSWORD',
      'VITE_OPENAI_API_KEY',
      'VITE_OPENAI_API_KEY_2',
    ];
    const no = [
      'VITE_SECRET_SANTA',
      'VITE_PASSWORD_RESET_URL',
      'VITE_PASSWORD_POLICY',
      'VITE_OPENAI_API_KEY_NAME',
      'VITE_SECRET_PAGE',
    ];
    for (const n of ok) expect(names(nextData({ [n]: val(n) })), n).toEqual([n]);
    for (const n of no) expect(names(nextData({ [n]: val(n) })), n).toEqual([]);
  });

  it('DATABASE_URL needs a parsed URL with a password and a public host', () => {
    const n = 'NEXT_PUBLIC_DATABASE_URL';
    const pw = val('dbpw', 20);
    const url = (rest: string) => `postgres://app:${pw}@${rest}/prod`;
    expect(fires({ [n]: url('db.prod-cluster.eu-west-1.rds.amazonaws.com:5432') })).toHaveLength(1);
    expect(fires({ [n]: url('203.0.113.9') })).toHaveLength(1);
    for (const host of [
      'localhost',
      'db.localhost',
      '127.0.0.1',
      '0.0.0.0',
      '[::1]',
      '10.1.2.3',
      '172.16.0.4',
      '172.31.9.9',
      '192.168.1.5',
      '169.254.1.1',
      'db',
      'postgres.internal',
      'db.local',
      'db.lan',
    ]) {
      expect(fires({ [n]: url(host) }), host).toEqual([]);
    }
    for (const bad of [
      `postgres://app@db.prod-cluster.eu-west-1.rds.amazonaws.com/prod`, // no password
      `postgres://app:@db.prod-cluster.eu-west-1.rds.amazonaws.com/prod`,
      `not a url at all ${pw}`,
      val('dbpw', 30),
    ]) {
      expect(fires({ [n]: bad }), bad).toEqual([]);
    }
  });

  it('emails, dates, booleans, routes and non-ASCII or spaced values are not findings', () => {
    const n = 'VITE_ADMIN_PASSWORD';
    for (const v of [
      'someone@acme.com',
      '2026-12-24',
      '2026-12-24T10:00:00Z',
      'true',
      '/account/reset-password',
      './reset/password',
      'https://acme.com/reset-password',
      'Clientgeheimnis\u00e4',
      '\u00fcber-geheim-wort',
      'two words here',
    ]) {
      expect(fires({ [n]: v }), v).toEqual([]);
    }
  });

  it('a plain word under a qualifying name is LOW and says it may be a secret', () => {
    const got = fires({
      NEXT_PUBLIC_CLIENT_SECRET: 'Clientgeheimnis',
      VITE_ADMIN_PASSWORD: 'letmein99',
    });
    const word = got.find((f) => f.evidence.includes('NEXT_PUBLIC_CLIENT_SECRET'))!;
    expect(word).toMatchObject({
      severity: 'low',
      category: 'secret',
      ruleId: PUBLIC_ENV_RULE.ruleId,
    });
    expect(word.title).toMatch(/may /i);
    expect(word.description).toMatch(/may be a secret/);
    expect(JSON.stringify(word)).not.toContain('Clientgeheimnis');
    // a value with a digit is not a plain word
    expect(got.find((f) => f.evidence.includes('VITE_ADMIN_PASSWORD'))!.severity).toBe('high');
    expect(fires({ VITE_ADMIN_PASSWORD: 'swordfish' })[0].severity).toBe('low');
    expect(fires({ VITE_ADMIN_PASSWORD: 'correct-horse-battery' })[0].severity).toBe('low');
  });

  it('a low finding costs 3 points and cannot block the badge or fail fail-on high', () => {
    const [f] = fires({ NEXT_PUBLIC_CLIENT_SECRET: 'Clientgeheimnis' });
    const report = buildMockScanReport(U);
    report.findings = [f];
    expect(scoreFromFindings([f])).toBe(97);
    expect(
      badgeBlockers({ ...report, summary: { ...report.summary, score: 97, high: 0, critical: 0 } }),
    ).not.toContain('severity');
  });
});

describe('review 3: RSC text rows are length-prefixed in UTF-8 bytes', () => {
  const flightOf = (text: string) =>
    `<script>self.__next_f.push([1,${JSON.stringify(text)}])</script>`;
  const textRow = (id: string, body: string) =>
    `${id}:T${Buffer.byteLength(body).toString(16)},${body}`;

  it('rows after a text row (no trailing newline) are still read', () => {
    const v = val('after');
    const text =
      textRow('1', 'plain text\nwith a newline') + row('2', { NEXT_PUBLIC_API_SECRET: v }) + '\n';
    expect(names(flightOf(text))).toEqual(['NEXT_PUBLIC_API_SECRET']);
  });

  it('counts bytes, not characters, for multi-byte text', () => {
    const v = val('multibyte');
    const body = 'h\u00e9llo \u4e16\u754c \ud83d\ude00 end';
    expect(Buffer.byteLength(body)).toBeGreaterThan(body.length);
    const text = textRow('1', body) + row('2', { VITE_JWT_SECRET: v }) + '\n';
    expect(names(flightOf(text))).toEqual(['VITE_JWT_SECRET']);
  });

  it('a line inside a text row cannot fire', () => {
    const v = val('inside');
    const body = `line one\n3:{"NEXT_PUBLIC_API_SECRET":"${v}"}\nline three`;
    const text = textRow('1', body) + row('2', { ok: 1 }) + '\n';
    expect(names(flightOf(text))).toEqual([]);
  });

  it('a truncated or lying length never crashes or loops', () => {
    const v = val('lying');
    for (const text of [
      '1:Tffff,short',
      '1:T,nolength' + row('2', { VITE_JWT_SECRET: v }),
      '1:T0,' + row('2', { VITE_JWT_SECRET: v }) + '\n',
      '1:Tzz,' + row('2', { VITE_JWT_SECRET: v }) + '\n',
      '1:T' + 'f'.repeat(100) + ',x',
    ]) {
      expect(() => scanPublicEnvNames(flightOf(text), U)).not.toThrow();
    }
    // a zero length still lets the next row be read
    expect(names(flightOf('1:T0,' + row('2', { VITE_JWT_SECRET: v }) + '\n'))).toEqual([
      'VITE_JWT_SECRET',
    ]);
  });
});

describe('review 4: linear time on the quadratic shapes', () => {
  const KB = 1024;
  const best = (fn: () => unknown, runs = 3) => {
    let m = Infinity;
    for (let i = 0; i < runs; i++) {
      const t = performance.now();
      fn();
      m = Math.min(m, performance.now() - t);
    }
    return m;
  };
  const shapes: Array<{ label: string; build: (bytes: number) => string }> = [
    {
      label: 'VITE_SECRET values made of 4096 "<"',
      build: (bytes) => {
        const one = JSON.stringify({ VITE_SECRET: '<'.repeat(4096) });
        const n = Math.floor(bytes / one.length);
        return `<script id="__NEXT_DATA__">{"a":[${Array.from({ length: n }, () => one).join(',')}]}</script>`;
      },
    },
    {
      label: 'newline-only flight text',
      build: (bytes) =>
        `<script>self.__next_f.push([1,${JSON.stringify('\n'.repeat(bytes))}])</script>`,
    },
    {
      label: 'flight text with no newline and many colons',
      build: (bytes) =>
        `<script>self.__next_f.push([1,${JSON.stringify('1:'.repeat(bytes / 2))}])</script>`,
    },
    {
      label: 'http://a:a:a:... values',
      build: (bytes) => {
        const one = JSON.stringify({ VITE_SECRET: `http://${'a:'.repeat(2040)}` });
        const n = Math.floor(bytes / one.length);
        return `<script id="__NEXT_DATA__">{"a":[${Array.from({ length: n }, () => one).join(',')}]}</script>`;
      },
    },
    {
      label: 'DATABASE_URL values with long colon runs',
      build: (bytes) => {
        const one = JSON.stringify({ VITE_DATABASE_URL: `postgres://${'a:'.repeat(2040)}` });
        const n = Math.floor(bytes / one.length);
        return `<script id="__NEXT_DATA__">{"a":[${Array.from({ length: n }, () => one).join(',')}]}</script>`;
      },
    },
  ];
  for (const { label, build } of shapes) {
    it(`grows linearly: ${label}`, () => {
      const small = build(200 * KB);
      const big = build(1536 * KB);
      const tSmall = Math.max(
        best(() => scanPublicEnvNames(small, U)),
        2,
      );
      const tBig = best(() => scanPublicEnvNames(big, U));
      // 7.7x the input: linear is about 8x; quadratic would be about 60x
      expect(tBig / tSmall).toBeLessThan(25);
      expect(tBig).toBeLessThan(2500);
    });
  }
});

describe('review 5: a weaker "probably public" note never hides a higher env-name finding', () => {
  it('RESEND key beside public keys: the env-name rule reports high and the note is dropped', () => {
    const resend = `re_${val('resend', 32)}`;
    const data = {
      NEXT_PUBLIC_RESEND_API_KEY: resend,
      NEXT_PUBLIC_STRIPE_KEY: FAKE.stripePublishable,
      NEXT_PUBLIC_POSTHOG_KEY: `phc_${val('ph', 40)}`,
      NEXT_PUBLIC_WALLETCONNECT_PROJECT_ID: 'a1b2c3d4e5f60718a1b2c3d4e5f60718',
    };
    const html = nextData(data);
    const reported = new Set<string>();
    const weak: WeakNotes = { notes: new Map(), superseded: new Set() };
    const base = scanTextForSecrets(html, U, reported, weak);
    const env = scanPublicEnvNames(html, U, reported, weak);
    expect(env).toHaveLength(1);
    expect(env[0].severity).toBe('high');
    const kept = base.filter((f) => !weak.superseded.has(f));
    expect(base.some((f) => f.ruleId === 'secret.browser_config_key')).toBe(true);
    expect(kept.some((f) => f.ruleId === 'secret.browser_config_key')).toBe(false);
  });

  it('a note for a value the env-name rule does not report stays', () => {
    const html = nextData({
      NEXT_PUBLIC_ALCHEMY_API_KEY: val('alch', 32),
    });
    const weak: WeakNotes = { notes: new Map(), superseded: new Set() };
    const base = scanTextForSecrets(html, U, new Set(), weak);
    scanPublicEnvNames(html, U, new Set(), weak);
    expect(base.filter((f) => !weak.superseded.has(f)).length).toBe(base.length);
  });
});
