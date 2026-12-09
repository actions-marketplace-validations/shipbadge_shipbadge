import { vi } from 'vitest';
// Settings every route test needs; individual tests override them with vi.stubEnv.
process.env.QUOTA_HMAC_KEY ??= 'test-only-hmac-key-0123456789abcdef0123456789abcdef0123';
process.env.MAINTENANCE_TOKEN ??= 'test-only-maintenance-token-0123456789abcdef0123456789';

// DOM matchers (toHaveTextContent, ...) for the component tests, which opt into jsdom with a
// `@vitest-environment jsdom` docblock. Harmless in the node environment.
import '@testing-library/jest-dom/vitest';

// jsdom lacks these; the component tests need them to exist (and some replace the mocks).
if (typeof window !== 'undefined') {
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
  window.scrollTo = vi.fn();
}

// The scan engine's email/DNS checks use node:dns/promises resolvers. Unit tests must never reach
// the network: by default every resolver lookup fails like a SERVFAIL, which the checks treat as
// "unknown" (no finding). DNS tests pass their own `dnsResolver`.
vi.mock('node:dns/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:dns/promises') & { default: object }>();
  const fail = () =>
    Promise.reject(Object.assign(new Error('test: DNS disabled'), { code: 'ESERVFAIL' }));
  // The scan creates its own Resolver (timeout, one try, cancel); it fails the same way.
  class FailingResolver {
    resolveTxt = fail;
    resolveMx = fail;
    resolveCaa = fail;
    cancel() {}
  }
  const patched = {
    resolveTxt: fail,
    resolveMx: fail,
    resolveCaa: fail,
    Resolver: FailingResolver,
  };
  return { ...actual, ...patched, default: { ...actual.default, ...patched } };
});
