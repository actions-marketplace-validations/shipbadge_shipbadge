import { describe, it, expect } from 'vitest';
import {
  SENSITIVE_PATH_PROBES,
  evaluatePathProbe,
  looksLikeHtml,
} from '../lib/scanner/rules/paths';
import { FAKE, fakeJwt } from './helpers/secretFixtures.js';

const probe = (path: string) => {
  const p = SENSITIVE_PATH_PROBES.find((x) => x.path === path);
  if (!p) throw new Error(`no probe for ${path}`);
  return p;
};

const ENV_BODY = [
  '# production',
  'NODE_ENV=production',
  `AWS_ACCESS_KEY_ID=${FAKE.awsAccessKey}`,
  `AWS_SECRET_ACCESS_KEY=${FAKE.awsSecret}`,
  `STRIPE_SECRET_KEY=${FAKE.stripeLive}`,
  `OPENAI_API_KEY=${FAKE.openaiProject}`,
  `GITHUB_TOKEN=${FAKE.githubClassic}`,
  `DATABASE_URL=postgres://app:${FAKE.dbPassword}@db.internal:5432/prod`,
  `SUPABASE_SERVICE_ROLE_KEY=${fakeJwt('service_role')}`,
  `JWT_SECRET=${FAKE.genericKey}`,
  `export REDIS_URL=redis://default:${FAKE.dbPassword}@cache.internal:6379`,
].join('\n');

const ALL_SECRET_VALUES = [
  FAKE.awsSecret,
  FAKE.stripeLive,
  FAKE.openaiProject,
  FAKE.githubClassic,
  FAKE.dbPassword,
  fakeJwt('service_role'),
  FAKE.genericKey,
];

describe('path probe evidence never contains a secret value', () => {
  for (const path of ['/.env', '/.env.local', '/.env.production']) {
    it(`${path}: describes the hit, hides every value`, () => {
      const finding = evaluatePathProbe(probe(path), 200, ENV_BODY, `https://t.test${path}`);
      expect(finding).not.toBeNull();
      const dump = JSON.stringify(finding);
      for (const s of ALL_SECRET_VALUES) expect(dump).not.toContain(s);
      expect(finding!.evidence).toContain('values hidden');
      expect(finding!.evidence).toMatch(/\d+ KEY=value lines?/);
      expect(finding!.evidence).toContain('AWS_SECRET_ACCESS_KEY'); // names are fine
      expect(finding!.evidence.length).toBeLessThanOrEqual(280);
    });
  }

  it('hides values even when the file is huge or the secret straddles the old 280-char cut', () => {
    const body = `${'#'.repeat(270)}\nSTRIPE_SECRET_KEY=${FAKE.stripeLive}\n${ENV_BODY}`;
    const finding = evaluatePathProbe(probe('/.env'), 200, body, 'https://t.test/.env');
    const dump = JSON.stringify(finding);
    expect(dump).not.toContain(FAKE.stripeLive);
    expect(dump).not.toContain(FAKE.stripeLive.slice(0, 15));
  });

  it('does not echo a secret that is used as a variable name or inside a quoted value', () => {
    const body = `"${FAKE.githubClassic}"=1\nKEY="${FAKE.openaiProject}"`;
    const finding = evaluatePathProbe(probe('/.env'), 200, body, 'https://t.test/.env');
    const dump = JSON.stringify(finding);
    expect(dump).not.toContain(FAKE.githubClassic);
    expect(dump).not.toContain(FAKE.openaiProject);
  });

  it('/config.json: describes the hit without copying the body', () => {
    const body = JSON.stringify({
      apiKey: FAKE.genericKey,
      secret: FAKE.dbPassword,
      stripe: FAKE.stripeLive,
    });
    const finding = evaluatePathProbe(
      probe('/config.json'),
      200,
      body,
      'https://t.test/config.json',
    );
    expect(finding).not.toBeNull();
    const dump = JSON.stringify(finding);
    for (const s of [FAKE.genericKey, FAKE.dbPassword, FAKE.stripeLive])
      expect(dump).not.toContain(s);
    expect(finding!.evidence).toContain('body content not stored');
  });

  it('/dump.sql and /debug and /health never copy body text', () => {
    const sql = `CREATE TABLE users (id int);\nINSERT INTO users VALUES (1,'${FAKE.dbPassword}');`;
    const f1 = evaluatePathProbe(probe('/dump.sql'), 200, sql, 'https://t.test/dump.sql');
    expect(f1).not.toBeNull();
    expect(JSON.stringify(f1)).not.toContain(FAKE.dbPassword);
    const health = JSON.stringify({
      checks: { database: 'ok' },
      memory: 1,
      secretLength: 64,
      key: FAKE.stripeLive,
    });
    const f2 = evaluatePathProbe(probe('/health'), 200, health, 'https://t.test/health');
    expect(f2).not.toBeNull();
    expect(JSON.stringify(f2)).not.toContain(FAKE.stripeLive);
    const f3 = evaluatePathProbe(
      probe('/debug'),
      200,
      `trace token=${FAKE.bearer} ${FAKE.githubClassic}`,
      'https://t.test/debug',
    );
    expect(f3).not.toBeNull();
    expect(JSON.stringify(f3)).not.toContain(FAKE.githubClassic);
    expect(JSON.stringify(f3)).not.toContain(FAKE.bearer);
  });

  it('/.git/HEAD keeps the harmless ref line', () => {
    const finding = evaluatePathProbe(
      probe('/.git/HEAD'),
      200,
      'ref: refs/heads/main\n',
      'https://t.test/.git/HEAD',
    );
    expect(finding).not.toBeNull();
    expect(finding!.evidence).toContain('ref: refs/heads/main');
  });
});

describe('path probe false-positive guards', () => {
  it('ignores an SPA index.html served for any path probe, even when HTML mentions keywords', () => {
    const html = `<!doctype html><html><head><meta name="x" content="y=z"></head><body>checks memory apiKey CREATE TABLE ref: refs/heads/main</body></html>`;
    expect(looksLikeHtml(html)).toBe(true);
    for (const path of [
      '/.env',
      '/.git/HEAD',
      '/health',
      '/api/health',
      '/debug',
      '/backup.zip',
      '/config.json',
      '/dump.sql',
    ]) {
      expect(evaluatePathProbe(probe(path), 200, html, `https://t.test${path}`)).toBeNull();
    }
  });

  it('ignores comment-prefixed HTML when Content-Type is text/html', () => {
    const html = `<!-- banner --><div>checks memory</div>`;
    expect(
      evaluatePathProbe(
        probe('/health'),
        200,
        html,
        'https://t.test/health',
        'text/html; charset=utf-8',
      ),
    ).toBeNull();
    expect(
      evaluatePathProbe(
        probe('/debug'),
        200,
        'Not Found page',
        'https://t.test/debug',
        'text/html',
      ),
    ).toBeNull();
  });

  it('requires zip magic bytes or binary content-type for /backup.zip, and JSON shape for /config.json', () => {
    expect(
      evaluatePathProbe(
        probe('/backup.zip'),
        200,
        'plain text not found',
        'https://t.test/backup.zip',
      ),
    ).toBeNull();
    const realZip = evaluatePathProbe(
      probe('/backup.zip'),
      200,
      'PK\x03\x04archive-data',
      'https://t.test/backup.zip',
      'application/zip',
    );
    expect(realZip?.severity).toBe('high');

    expect(
      evaluatePathProbe(
        probe('/config.json'),
        200,
        'apiKey is disabled on this route',
        'https://t.test/config.json',
      ),
    ).toBeNull();
  });

  it('ignores a 200 with no KEY=value lines', () => {
    expect(
      evaluatePathProbe(probe('/.env'), 200, 'Not found, sorry = (', 'https://t.test/.env'),
    ).toBeNull();
  });

  it('ignores 404s and 500s', () => {
    expect(evaluatePathProbe(probe('/.env'), 404, ENV_BODY, 'https://t.test/.env')).toBeNull();
    expect(evaluatePathProbe(probe('/.env'), 500, ENV_BODY, 'https://t.test/.env')).toBeNull();
  });

  it('keeps the probe severity and location', () => {
    const f = evaluatePathProbe(probe('/.env'), 200, 'A=1\nB=2', 'https://t.test/.env');
    expect(f?.severity).toBe('critical');
    expect(f?.location).toBe('https://t.test/.env');
    expect(f?.evidence).toContain('2 KEY=value lines');
  });
});
