import { randomBytes } from 'node:crypto';
import { defineConfig, devices } from '@playwright/test';

const PORT = 3100;
const BACKEND_PORT = 3101;
// The e2e server's badge key and the tests' token minting must agree. Generated per run (and
// inherited by the test workers through the environment), never written in a file.
const generatedBadgeKey =
  process.env.E2E_BADGE_KEY === undefined || process.env.E2E_SHARE_ID === undefined;
process.env.E2E_BADGE_KEY ??= randomBytes(48).toString('base64url');
// A seeded shared-report id for /r/{id} and a fake key for the share token, both made per run.
process.env.E2E_SHARE_ID ??= randomBytes(16).toString('base64url');
process.env.E2E_SHARE_KEY ??= randomBytes(48).toString('base64url');
process.env.E2E_BACKEND_PORT ??= String(BACKEND_PORT);
/** Point at an already running server (e.g. `next dev`) instead of starting `next start`. */
const EXTERNAL_BASE_URL = process.env.E2E_BASE_URL;

/**
 * Runs against a production build served by `next start`. /api/scan is mocked in every test with
 * route interception, so no scan ever runs and no quota is spent.
 */
export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: EXTERNAL_BASE_URL ?? `http://127.0.0.1:${PORT}`,
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'desktop',
      use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 800 } },
    },
    {
      name: 'mobile',
      use: {
        ...devices['Pixel 7'],
        viewport: { width: 390, height: 844 },
        isMobile: true,
        hasTouch: true,
      },
    },
  ],
  webServer: EXTERNAL_BASE_URL
    ? undefined
    : [
        {
          // Answers share_get for the seeded id, so /r/{id} renders through the real server code.
          command: 'node e2e/fake-backend.mjs',
          url: `http://127.0.0.1:${BACKEND_PORT}/health`,
          reuseExistingServer: false,
          timeout: 20_000,
          env: {
            E2E_BACKEND_PORT: process.env.E2E_BACKEND_PORT,
            E2E_SHARE_ID: process.env.E2E_SHARE_ID,
          },
        },
        {
          command: `npx next start -p ${PORT} -H 127.0.0.1`,
          url: `http://127.0.0.1:${PORT}/api/health`,
          // A server started earlier has other keys, so never reuse it when they are new.
          reuseExistingServer: !process.env.CI && !generatedBadgeKey,
          timeout: 60_000,
          env: {
            QUOTA_HMAC_KEY: 'e2e-only-hmac-key-0123456789abcdef0123456789abcdef0123456',
            BADGE_HMAC_KEY: process.env.E2E_BADGE_KEY,
            SHARE_HMAC_KEY: process.env.E2E_SHARE_KEY,
            MAINTENANCE_TOKEN: 'e2e-only-maintenance-token-0123456789abcdef0123456789abcdef',
            AMPLIFY_BACKEND_URL: `http://127.0.0.1:${BACKEND_PORT}`,
            // The Data API client signs its calls; the fake backend ignores the signature.
            AWS_ACCESS_KEY_ID: 'e2e-fake-access-key',
            AWS_SECRET_ACCESS_KEY: randomBytes(24).toString('hex'),
            AWS_REGION: 'us-east-1',
          },
        },
      ],
});
