// Settings every route test needs; individual tests override them with vi.stubEnv.
process.env.QUOTA_HMAC_KEY ??= 'test-only-hmac-key-0123456789abcdef0123456789abcdef0123';
process.env.MAINTENANCE_TOKEN ??= 'test-only-maintenance-token-0123456789abcdef0123456789';

// DOM matchers (toHaveTextContent, ...) for the component tests, which opt into jsdom with a
// `@vitest-environment jsdom` docblock. Harmless in the node environment.
import '@testing-library/jest-dom/vitest';

// jsdom lacks these; the component tests need them to exist (and some replace the mocks).
if (typeof window !== 'undefined') {
  const { vi } = await import('vitest');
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
