import { describe, it, expect } from 'vitest';
import {
  SECRET_RULES,
  scanTextForSecrets,
  redactKnownSecrets,
  isPublicByDesignKey,
} from '../lib/scanner/rules/secrets';
import { sanitizeEvidenceText } from '../lib/scanner/redact';
import { FAKE, PEM_HEADER, fakeJwt } from './helpers/secretFixtures.js';

const titles = (body: string) =>
  scanTextForSecrets(body, 'https://t.test/a.js').map((f) => f.title);
const severities = (body: string) =>
  scanTextForSecrets(body, 'https://t.test/a.js').map((f) => f.severity);

/** One or more positive samples for every rule id. A rule without a sample fails the coverage test below. */
const POSITIVES: Record<string, Array<{ label: string; body: string }>> = {
  aws_access_key: [{ label: 'documented example key', body: `var k="${FAKE.awsAccessKey}";` }],
  aws_secret_key: [
    { label: 'env style', body: `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecret}` },
    { label: 'quoted js', body: `aws_secret_access_key: "${FAKE.awsSecret}"` },
  ],
  stripe_live: [{ label: 'sk_live', body: `Stripe("${FAKE.stripeLive}")` }],
  stripe_restricted: [{ label: 'rk_live', body: `key:"${FAKE.stripeRestricted}"` }],
  openai: [
    { label: 'legacy sk-', body: `const k="${FAKE.openaiLegacy}"` },
    { label: 'sk-proj-', body: `const k="${FAKE.openaiProject}"` },
    { label: 'sk-svcacct-', body: `const k="${FAKE.openaiServiceAccount}"` },
    { label: 'sk-admin-', body: `const k="${FAKE.openaiAdmin}"` },
  ],
  anthropic: [{ label: 'sk-ant-', body: `x="${FAKE.anthropic}"` }],
  gemini_api_key: [
    { label: 'VITE_GEMINI_API_KEY env var', body: `VITE_GEMINI_API_KEY="${FAKE.geminiApiKey}"` },
    {
      label: 'NEXT_PUBLIC_GOOGLE_GENERATIVE_AI_API_KEY',
      body: `const NEXT_PUBLIC_GOOGLE_GENERATIVE_AI_API_KEY = '${FAKE.geminiApiKey}';`,
    },
    {
      label: 'GoogleGenAI SDK constructor',
      body: `const ai = new GoogleGenAI({ apiKey: "${FAKE.geminiApiKey}" });`,
    },
    {
      label: 'generativelanguage endpoint URL',
      body: `fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${FAKE.geminiApiKey}")`,
    },
  ],
  github_pat: [
    { label: 'ghp_', body: `token="${FAKE.githubClassic}"` },
    { label: 'github_pat_', body: `token="${FAKE.githubFineGrained}"` },
  ],
  github_oauth: [
    { label: 'gho_', body: FAKE.githubOauth },
    { label: 'ghu_', body: FAKE.githubUser },
    { label: 'ghs_', body: FAKE.githubServer },
    { label: 'ghr_', body: FAKE.githubRefresh },
  ],
  slack_token: [
    { label: 'xoxb- bot token', body: `new WebClient("${FAKE.slackBot}")` },
    {
      label: 'xoxb- in an apiKey assignment (not double counted as generic)',
      body: `slackApiKey: "${FAKE.slackBot}"`,
    },
  ],
  supabase_service_role: [
    { label: 'role claim', body: `createClient(url,"${fakeJwt('service_role')}")` },
  ],
  supabase_secret_key: [{ label: 'sb_secret_', body: `key="${FAKE.supabaseSecret}"` }],
  firebase_private_key: [
    { label: 'PKCS8', body: PEM_HEADER },
    { label: 'RSA', body: '-----BEGIN RSA PRIVATE KEY-----\nMIIE...' },
    { label: 'EC', body: '-----BEGIN EC PRIVATE KEY-----' },
    { label: 'OPENSSH', body: '-----BEGIN OPENSSH PRIVATE KEY-----' },
  ],
  generic_api_key: [
    { label: 'js assignment', body: `const apiKey = "${FAKE.genericKey}";` },
    { label: 'object literal', body: `{apikey:'${FAKE.genericKey}'}` },
    { label: 'quoted JSON name', body: `{"api_key": "${FAKE.genericKey}"}` },
    { label: 'secret_key', body: `secret_key = "${FAKE.genericKey}"` },
  ],
};

describe('secret rules: positives', () => {
  it('has at least one positive sample for every rule', () => {
    for (const rule of SECRET_RULES) {
      expect(POSITIVES[rule.id], `no positive sample for ${rule.id}`).toBeDefined();
    }
  });

  for (const rule of SECRET_RULES) {
    for (const sample of POSITIVES[rule.id] ?? []) {
      it(`${rule.id}: ${sample.label}`, () => {
        const found = scanTextForSecrets(sample.body, 'https://t.test/a.js');
        expect(found.map((f) => f.title)).toContain(rule.name);
        const hit = found.find((f) => f.title === rule.name)!;
        expect(hit.severity).toBe(rule.severity);
        expect(hit.category).toBe('secret');
        expect(hit.evidence).toMatch(/^Redacted preview: /);
      });
    }
  }
});

describe('secret rules: negatives and public-by-design keys', () => {
  const anon = fakeJwt('anon');
  const authed = fakeJwt('authenticated');

  const NONE: Array<{ label: string; body: string }> = [
    {
      label: 'Stripe publishable (live) in an api_key assignment',
      body: `const apiKey = "${FAKE.stripePublishable}";`,
    },
    {
      label: 'Stripe publishable (test) in an api_key assignment',
      body: `apiKey: '${FAKE.stripePublishableTest}'`,
    },
    { label: 'Stripe publishable bare', body: `Stripe("${FAKE.stripePublishable}")` },
    { label: 'Stripe test secret key', body: `secret_key = "${FAKE.stripeTest}"` },
    {
      label: 'Firebase web API key',
      body: `firebaseConfig = { apiKey: "${FAKE.firebaseWebKey}" }`,
    },
    {
      label: 'Firebase web config with AIza key',
      body: `const firebaseConfig = { apiKey: "${FAKE.geminiApiKey}", authDomain: "app.firebaseapp.com", projectId: "demo-123" };`,
    },
    {
      label: 'Google Maps browser key',
      body: `const src = "https://maps.googleapis.com/maps/api/js?key=${FAKE.geminiApiKey}&libraries=places";`,
    },
    { label: 'Supabase publishable key', body: `apikey: "${FAKE.supabasePublishable}"` },
    { label: 'Supabase anon JWT bare', body: `const k = "${anon}"` },
    { label: 'Supabase anon JWT in an apiKey assignment', body: `apiKey: "${anon}"` },
    { label: 'Supabase authenticated JWT', body: `const t = "${authed}"` },
    {
      label: 'anon JWT next to the words service_role (role claim decides, not context)',
      body: `// never ship the service_role key\nconst SUPABASE_ANON_KEY = "${anon}"`,
    },
    { label: 'JWT without a role claim', body: `const t = "${fakeJwt(undefined)}"` },
    { label: 'JWT-looking junk', body: 'eyJ.eyJ.eyJ and eyJhbGciOiJIUzI1NiJ9.notbase64!.sig' },
    { label: 'placeholder value', body: 'api_key = "your_api_key_goes_here_123"' },
    { label: 'low-entropy value', body: 'apiKey: "aaaaaaaaaaaaaaaaaaaa"' },
    { label: 'xxxx value', body: 'apikey="xxxxxxxxxxxxxxxxxxxxxxxx"' },
    { label: 'too-short value', body: 'apiKey: "abc123"' },
    { label: 'short sk- prefix', body: 'const x = "sk-short"' },
    { label: 'sk- inside another word', body: 'const x = "task-abcdefghijklmnopqrstuvwxyz"' },
    { label: 'AKIA too short', body: 'AKIA1234' },
    { label: 'AKIA inside a longer token', body: 'XAKIAIOSFODNN7EXAMPLEX' },
    { label: 'plain text', body: '<html><body>Welcome to our key-lime pie recipe</body></html>' },
  ];

  for (const sample of NONE) {
    it(`does not report: ${sample.label}`, () => {
      expect(titles(sample.body)).toEqual([]);
    });
  }

  it('never rates public keys high or critical', () => {
    const body = [
      `apiKey: "${FAKE.firebaseWebKey}"`,
      `apiKey: "${FAKE.stripePublishable}"`,
      `apiKey: "${anon}"`,
      `apiKey: "${authed}"`,
    ].join('\n');
    expect(severities(body)).toEqual([]);
  });

  it('isPublicByDesignKey recognises the public formats and nothing secret', () => {
    for (const v of [
      FAKE.stripePublishable,
      FAKE.stripePublishableTest,
      FAKE.firebaseWebKey,
      FAKE.supabasePublishable,
      anon,
      authed,
    ]) {
      expect(isPublicByDesignKey(v)).toBe(true);
    }
    for (const v of [
      FAKE.stripeLive,
      FAKE.genericKey,
      fakeJwt('service_role'),
      FAKE.openaiProject,
    ]) {
      expect(isPublicByDesignKey(v)).toBe(false);
    }
  });

  it('reports sk-ant- as Anthropic only, never as OpenAI', () => {
    expect(titles(`x="${FAKE.anthropic}"`)).toEqual(['Anthropic API Key']);
  });

  it('does not double count a prefixed key that also sits in an api_key assignment', () => {
    expect(titles(`apiKey: "${FAKE.stripeLive}"`)).toEqual(['Stripe Live Secret Key']);
  });

  it('keeps reporting a service_role JWT assigned to apiKey as critical', () => {
    const found = scanTextForSecrets(`apiKey: "${fakeJwt('service_role')}"`, 'u');
    expect(found.some((f) => f.severity === 'critical')).toBe(true);
  });
});

describe('secret findings never contain the full secret', () => {
  it('redacts every kind of key in findings', () => {
    const secrets = [
      FAKE.awsAccessKey,
      FAKE.awsSecret,
      FAKE.stripeLive,
      FAKE.stripeRestricted,
      FAKE.openaiLegacy,
      FAKE.openaiProject,
      FAKE.anthropic,
      FAKE.githubClassic,
      FAKE.githubFineGrained,
      FAKE.githubOauth,
      fakeJwt('service_role'),
      FAKE.supabaseSecret,
      FAKE.genericKey,
    ];
    const body = [
      `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecret}`,
      ...secrets
        .filter((s) => s !== FAKE.awsSecret && s !== FAKE.genericKey)
        .map((s, i) => `var v${i}="${s}";`),
      `const apiKey="${FAKE.genericKey}";`,
    ].join('\n');
    const findings = scanTextForSecrets(body, 'https://t.test/bundle.js');
    expect(findings.length).toBeGreaterThanOrEqual(secrets.length - 1);
    const dump = JSON.stringify(findings);
    for (const s of secrets) expect(dump).not.toContain(s);
  });

  it('de-duplicates by full value: different JWTs sharing a header are separate findings', () => {
    const a = fakeJwt('service_role', 'aaaaaaaaaaaaaaaaaaaa');
    const b = fakeJwt('service_role', 'bbbbbbbbbbbbbbbbbbbb');
    expect(a.slice(0, 12)).toBe(b.slice(0, 12));
    expect(titles(`${a} ${b}`)).toEqual(['Supabase service_role JWT', 'Supabase service_role JWT']);
  });

  it('collapses an identical secret repeated many times into one finding', () => {
    expect(titles(`${FAKE.stripeLive} ${FAKE.stripeLive} ${FAKE.stripeLive}`)).toEqual([
      'Stripe Live Secret Key',
    ]);
  });

  it('reports keys that share a long prefix separately', () => {
    const k1 = FAKE.stripeLive;
    const k2 = FAKE.stripeLive.slice(0, -1) + 'Z';
    expect(titles(`${k1} ${k2}`)).toHaveLength(2);
  });
});

describe('sanitizeEvidenceText', () => {
  it('redacts NAME=value for env-style credential names', () => {
    const text = [
      `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecret}`,
      `STRIPE_SECRET_KEY=${FAKE.stripeLive}`,
      `DATABASE_PASSWORD=${FAKE.dbPassword}`,
      `SENTRY_DSN=https://abc123def456@o1234.ingest.sentry.io/99`,
      `api_key = '${FAKE.genericKey}'`,
      `"client_secret": "${FAKE.genericKey}"`,
    ].join('\n');
    const out = sanitizeEvidenceText(text, 5000);
    for (const s of [
      FAKE.awsSecret,
      FAKE.stripeLive,
      FAKE.dbPassword,
      FAKE.genericKey,
      'abc123def456',
    ]) {
      expect(out).not.toContain(s);
    }
    expect(out).toContain('AWS_SECRET_ACCESS_KEY');
  });

  it('redacts passwords in scheme://user:pass@host URIs', () => {
    const uris = [
      `postgres://app:${FAKE.dbPassword}@db.internal:5432/prod`,
      `mongodb+srv://admin:${FAKE.dbPassword}@cluster0.example.mongodb.net/db`,
      `redis://default:${FAKE.dbPassword}@cache.internal:6379`,
      `amqps://user:${FAKE.dbPassword}@mq.example.com/vhost`,
    ];
    for (const uri of uris) {
      const out = sanitizeEvidenceText(`CONN=${uri}`, 5000);
      expect(out).not.toContain(FAKE.dbPassword);
    }
    const out = sanitizeEvidenceText(
      `see postgres://app:${FAKE.dbPassword}@db.internal/prod for details`,
      5000,
    );
    expect(out).toContain('postgres://app:[REDACTED]@db.internal');
  });

  it('redacts bearer tokens and well-known token formats anywhere in the text', () => {
    const out = sanitizeEvidenceText(
      `Authorization: Bearer ${FAKE.bearer}\nlog: ${FAKE.githubClassic} and ${FAKE.openaiProject} and ${fakeJwt('anon')}`,
      5000,
    );
    for (const s of [FAKE.bearer, FAKE.githubClassic, FAKE.openaiProject, fakeJwt('anon')]) {
      expect(out).not.toContain(s);
    }
  });

  it('redacts before truncating so a secret cannot be cut into an unredacted fragment', () => {
    const pad = 'x'.repeat(480);
    const out = sanitizeEvidenceText(`${pad} ${FAKE.stripeLive}`, 500);
    expect(out).not.toContain(FAKE.stripeLive.slice(0, 15));
    expect(out.length).toBeLessThanOrEqual(500);
  });

  it('leaves ordinary text alone', () => {
    expect(sanitizeEvidenceText('NODE_ENV=production PORT=3000')).toBe(
      'NODE_ENV=production PORT=3000',
    );
  });
});

describe('redactKnownSecrets', () => {
  it('replaces known formats with previews and leaves public keys', () => {
    const out = redactKnownSecrets(
      `a ${FAKE.stripeLive} b ${FAKE.stripePublishable} c ${fakeJwt('service_role')} d GEMINI_API_KEY="${FAKE.geminiApiKey}"`,
    );
    expect(out).not.toContain(FAKE.stripeLive);
    expect(out).not.toContain(fakeJwt('service_role'));
    expect(out).not.toContain(FAKE.geminiApiKey);
    expect(out).toContain(FAKE.stripePublishable);
  });
});
