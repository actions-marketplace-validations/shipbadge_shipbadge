/**
 * Public client identifiers (WalletConnect/Reown, Alchemy/Infura, Statsig/Privy client keys, analytics
 * and CAPTCHA keys, Algolia search keys, Firebase web config) must not be rated as leaked secrets,
 * while real secrets keep their severity even when they sit next to public identifiers.
 * Values are generated at runtime; none of them is a real credential.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import {
  browserKeyVerdict,
  publicClientIdentifier,
  scanTextForSecrets,
} from '../lib/scanner/rules/secrets';
import { FAKE, PEM_HEADER, fakeJwt } from './helpers/secretFixtures.js';

/** Deterministic random-looking [A-Za-z0-9] string of length n. */
function rnd(seed: string, n: number): string {
  let out = '';
  for (let i = 0; out.length < n; i++) {
    out += createHash('sha256')
      .update(`${seed}:${i}`)
      .digest('base64')
      .replace(/[^A-Za-z0-9]/g, '');
  }
  return out.slice(0, n);
}
const hex32 = (seed: string) => createHash('md5').update(seed).digest('hex');

const scan = (body: string) =>
  scanTextForSecrets(body, 'https://cdn.app.example.test/assets/index.js');
const bySeverity = (body: string) => scan(body).map((f) => `${f.severity}:${f.title}`);

/** Shaped like the Uniswap web app config that scored 34 with four false "high" findings. */
function uniswapLikeConfig(extra = ''): string {
  return [
    'const e={isE2ETest:{}.IS_E2E_TEST,buildEnv:{}.BUILD_ENV,',
    `alchemyApiKey:"${rnd('alchemy', 32)}",`,
    `datadogClientToken:"pub${hex32('dd')}",`,
    `privyAppId:"${rnd('privyapp', 25).toLowerCase()}",`,
    `privyClientId:"client-${rnd('privyclient', 44)}",`,
    `statsigApiKey:"client-${rnd('statsig', 43)}",`,
    `tradingApiKey:"${rnd('trading', 40)}",`,
    `uniswapApiKey:"${rnd('uniswap', 40)}",`,
    extra,
    `walletConnectProjectId:"${hex32('wc')}"};`,
  ].join('');
}

describe('public client identifiers are not leaked secrets', () => {
  it('Uniswap-shaped browser config: no high findings (was 4 x high "Hardcoded API key assignment")', () => {
    const findings = scan(uniswapLikeConfig());
    expect(findings.filter((f) => f.severity === 'high' || f.severity === 'critical')).toEqual([]);

    const info = findings.filter((f) => f.severity === 'info');
    expect(info.map((f) => f.evidence)).toEqual([
      expect.stringMatching(/\(assigned to alchemyApiKey\)$/),
      expect.stringMatching(/\(assigned to statsigApiKey\)$/),
    ]);
    for (const f of info) {
      expect(f).toMatchObject({
        title: 'Public client identifier (not a secret)',
        ruleId: 'secret.public_client_identifier',
      });
      expect(f.description).toMatch(/public client identifier, not a secret/);
    }

    // Unknown first-party keys inside that config object: low, with the reason, never high.
    const low = findings.filter((f) => f.severity === 'low');
    expect(low.map((f) => f.evidence)).toEqual([
      expect.stringMatching(/\(assigned to tradingApiKey\)$/),
      expect.stringMatching(/\(assigned to uniswapApiKey\)$/),
    ]);
    expect(low[0]).toMatchObject({ category: 'secret', ruleId: 'secret.browser_config_key' });
    expect(low[0].description).toMatch(
      /next to public client identifiers \(alchemyApiKey, datadogClientToken, privyClientId, statsigApiKey\)/,
    );
  });

  it.each([
    ['Alchemy', `alchemyApiKey:"${rnd('a1', 32)}"`, /Alchemy/],
    ['Alchemy env style', `NEXT_PUBLIC_ALCHEMY_API_KEY="${rnd('a2', 32)}"`, /Alchemy/],
    ['Infura', `infuraApiKey: "${hex32('infura')}"`, /Infura/],
    ['WalletConnect', `walletConnectApiKey: "${hex32('wc2')}"`, /WalletConnect/],
    ['Reown', `REOWN_API_KEY="${hex32('reown')}"`, /WalletConnect \/ Reown/],
    ['Statsig client key', `statsigApiKey:"client-${rnd('s', 40)}"`, /Client-side SDK key/],
    ['PostHog', `posthogApiKey:"phc_${rnd('ph', 40)}"`, /PostHog/],
    ['Segment', `segmentApiKey:"${rnd('seg', 32)}"`, /Analytics/],
    ['Amplitude', `amplitudeApiKey:"${hex32('amp')}"`, /Analytics/],
    ['reCAPTCHA', `recaptchaApiKey:"${rnd('rc', 40)}"`, /CAPTCHA/],
    ['publishable', `publishableApiKey:"${rnd('pub', 30)}"`, /Publishable/],
    ['client', `clientApiKey:"${rnd('cl', 30)}"`, /Client-side/],
    ['Algolia search-only', `algoliasearch(appId,{searchApiKey:"${hex32('alg')}"})`, /Search-only/],
    [
      'Firebase web config apiKey',
      `const firebaseConfig={apiKey:"${rnd('fb', 39)}",authDomain:"x.firebaseapp.com",projectId:"x",appId:"1:2:web:3"}`,
      /Firebase/,
    ],
  ])('%s -> info', (_label, body, label) => {
    const findings = scan(body);
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('info');
    expect(findings[0].description).toMatch(label);
    expect(findings[0].evidence).toMatch(/^Redacted preview: \S{4}…\S{4} \(assigned to /);
  });

  it.each([
    ['Stripe publishable', `apiKey: "${FAKE.stripePublishable}"`],
    ['Firebase AIza web key', `apiKey: "${FAKE.firebaseWebKey}"`],
    [
      'Mapbox pk. token (not even matched)',
      `mapboxApiKey: "pk.${rnd('mb1', 60)}.${rnd('mb2', 22)}"`,
    ],
    ['Supabase anon JWT', `apiKey: "${fakeJwt('anon')}"`],
  ])('%s: never high (dropped as public by design)', (_label, body) => {
    expect(scan(body).filter((f) => f.severity !== 'info' && f.severity !== 'low')).toEqual([]);
  });
});

describe('real secrets keep their severity', () => {
  it('a lone unknown key assignment is still high', () => {
    expect(bySeverity(`const apiKey = "${FAKE.genericKey}";`)).toEqual([
      'high:Hardcoded API key assignment',
    ]);
  });

  it('one public neighbour is not enough to call an unknown key browser config', () => {
    const body = `{walletConnectProjectId:"${hex32('one')}",tradingApiKey:"${rnd('t1', 40)}"}`;
    expect(bySeverity(body)).toEqual(['high:Hardcoded API key assignment']);
  });

  it('"search" alone (no Algolia/Typesense/Meilisearch) is not a public search key', () => {
    expect(bySeverity(`serpSearchApiKey:"${rnd('serp', 40)}"`)).toEqual([
      'high:Hardcoded API key assignment',
    ]);
  });

  it.each([
    ['admin key', `adminApiKey:"${rnd('adm', 40)}",`],
    ['server key', `serverApiKey:"${rnd('srv', 40)}",`],
    ['provider name but secret', `alchemySecretKey:"${rnd('as', 32)}",`],
    ['service key', `SERVICE_API_KEY="${rnd('svc', 40)}",`],
    ['private key name', `privateApiKey:"${rnd('pv', 40)}",`],
  ])('%s inside a public-looking config object stays high', (_label, extra) => {
    const findings = scan(uniswapLikeConfig(extra));
    expect(findings.filter((f) => f.severity === 'high')).toHaveLength(1);
    expect(findings.find((f) => f.severity === 'high')?.title).toBe('Hardcoded API key assignment');
  });

  it('a secret-prefixed value assigned to a public-looking name stays high', () => {
    expect(bySeverity(`statsigApiKey:"secret-${rnd('ss', 40)}"`)).toEqual([
      'high:Hardcoded API key assignment',
    ]);
  });

  it.each([
    ['Stripe live secret', `stripeApiKey:"${FAKE.stripeLive}",`, 'critical:Stripe Live Secret Key'],
    ['AWS access key', `awsKey:"${FAKE.awsAccessKey}",`, 'critical:AWS Access Key ID'],
    [
      'OpenAI key exposed via NEXT_PUBLIC_',
      `NEXT_PUBLIC_OPENAI_API_KEY:"${FAKE.openaiProject}",`,
      'critical:OpenAI API Key',
    ],
    ['GitHub PAT', `githubToken:"${FAKE.githubClassic}",`, 'critical:GitHub Personal Access Token'],
    ['Slack bot token', `slackApiKey:"${FAKE.slackBot}",`, 'high:Slack Token'],
    [
      'Supabase service_role JWT',
      `supabaseKey:"${fakeJwt('service_role')}",`,
      'critical:Supabase service_role JWT',
    ],
    ['private key', `pem:"${PEM_HEADER}",`, 'critical:Firebase / GCP Private Key'],
  ])('%s next to public identifiers keeps its own severity', (_label, extra, expected) => {
    expect(bySeverity(uniswapLikeConfig(extra))).toContain(expected);
  });
});

describe('browserKeyVerdict / publicClientIdentifier', () => {
  it('labels by value format, name and provider; null when it may be a secret', () => {
    expect(
      publicClientIdentifier({ raw: `client-${rnd('x', 30)}`, name: 'someKey', context: '' }),
    ).toMatch(/Client-side SDK/);
    expect(
      publicClientIdentifier({
        raw: rnd('y', 30),
        name: 'NEXT_PUBLIC_INFURA_API_KEY',
        context: '',
      }),
    ).toMatch(/Infura/);
    expect(publicClientIdentifier({ raw: rnd('z', 30), name: 'apiKey', context: '' })).toBeNull();
    // Build-tool prefixes say "exposed to the browser", not "safe in the browser".
    expect(
      publicClientIdentifier({ raw: rnd('w', 30), name: 'PUBLIC_API_KEY', context: '' }),
    ).toBeNull();
    expect(
      publicClientIdentifier({ raw: rnd('v', 30), name: 'VITE_API_KEY', context: '' }),
    ).toBeNull();
  });

  it('returns low only with enough public neighbours, never for secret-looking names', () => {
    const context = uniswapLikeConfig();
    expect(browserKeyVerdict({ raw: rnd('t', 40), name: 'tradingApiKey', context })).toMatchObject({
      severity: 'low',
    });
    expect(browserKeyVerdict({ raw: rnd('t', 40), name: 'tradingSecretKey', context })).toBeNull();
    expect(
      browserKeyVerdict({ raw: rnd('t', 40), name: 'tradingApiKey', context: 'x' }),
    ).toBeNull();
    expect(
      browserKeyVerdict({ raw: rnd('a', 32), name: 'alchemyApiKey', context: '' }),
    ).toMatchObject({ severity: 'info' });
  });
});
