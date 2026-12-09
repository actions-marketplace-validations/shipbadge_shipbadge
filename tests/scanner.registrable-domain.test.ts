import { describe, expect, it } from 'vitest';
import { domainInfo, registrableDomain } from '../lib/scanner/registrableDomain';

describe('registrableDomain', () => {
  it.each([
    ['example.com', 'example.com'],
    ['www.example.com', 'example.com'],
    ['a.b.c.example.org', 'example.org'],
    ['shop.example.co.uk', 'example.co.uk'],
    ['example.com.au', 'example.com.au'],
    ['EXAMPLE.com.', 'example.com'],
  ])('%s -> %s', (h, r) => expect(registrableDomain(h)).toBe(r));

  it.each(['localhost', '127.0.0.1', '[::1]', 'co.uk', ''])('%s -> null', (h) =>
    expect(registrableDomain(h)).toBeNull(),
  );

  it('shared-hosting hosts are flagged and keep their own label', () => {
    expect(domainInfo('my-app.vercel.app')).toMatchObject({
      registrable: 'my-app.vercel.app',
      sharedHosting: true,
    });
    expect(domainInfo('preview-x--app.amplify.app').sharedHosting).toBe(true);
    expect(domainInfo('main.d1abc.amplifyapp.com').sharedHosting).toBe(true);
    expect(domainInfo('vercel.app')).toMatchObject({ registrable: null, sharedHosting: true });
    expect(domainInfo('notvercel.app').sharedHosting).toBe(false);
  });
});
