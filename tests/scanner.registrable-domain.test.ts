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

describe('public suffix list snapshot', () => {
  it.each([
    ['www.iitb.ac.in', 'iitb.ac.in'],
    ['data.gov.in', 'data.gov.in'],
    ['portal.gov.br', 'portal.gov.br'],
    ['www.impots.gouv.fr', 'impots.gouv.fr'],
    ['www.tsinghua.edu.cn', 'tsinghua.edu.cn'],
    ['www.moe.gov.cn', 'moe.gov.cn'],
    ['www.u-tokyo.ac.jp', 'u-tokyo.ac.jp'],
    ['www.kantei.go.jp', 'kantei.go.jp'],
    ['www.health.gov.au', 'health.gov.au'],
    ['www.unimelb.edu.au', 'unimelb.edu.au'],
    ['www.auckland.ac.nz', 'auckland.ac.nz'],
    ['www.example.com.br', 'example.com.br'],
    ['shop.example.co.jp', 'example.co.jp'],
    ['a.b.example.co.za', 'example.co.za'],
  ])('%s -> %s (ICANN second-level suffixes are not shared hosting)', (h, r) => {
    expect(domainInfo(h)).toMatchObject({ registrable: r, sharedHosting: false });
  });

  it.each([
    'ac.in',
    'gov.in',
    'gov.br',
    'gouv.fr',
    'edu.cn',
    'gov.cn',
    'ac.jp',
    'go.jp',
    'gov.au',
    'edu.au',
    'ac.nz',
  ])('the bare suffix %s has no registrable domain', (s) =>
    expect(registrableDomain(s)).toBeNull(),
  );

  it('wildcard and exception rules work', () => {
    // *.ck is a wildcard suffix, !www.ck an exception.
    expect(registrableDomain('a.b.ck')).toBe('a.b.ck');
    expect(registrableDomain('www.ck')).toBe('www.ck');
    expect(registrableDomain('b.ck')).toBeNull();
  });

  it('an unknown top-level domain falls back to the last two labels', () => {
    expect(registrableDomain('www.example.zzzunknown')).toBe('example.zzzunknown');
  });
});

describe('shared hosting platforms', () => {
  it.each([
    ['someone.hf.space', 'someone.hf.space'],
    ['app.streamlit.app', 'app.streamlit.app'],
    ['store.myshopify.com', 'store.myshopify.com'],
    ['page.notion.site', 'page.notion.site'],
    ['x.azureedge.net', 'x.azureedge.net'],
    ['site.azurewebsites.net', 'site.azurewebsites.net'],
    ['blog.blogspot.com', 'blog.blogspot.com'],
    ['blog.wordpress.com', 'blog.wordpress.com'],
    ['me.github.io', 'me.github.io'],
    ['me.gitlab.io', 'me.gitlab.io'],
    ['proj.pages.dev', 'proj.pages.dev'],
    ['api.workers.dev', 'api.workers.dev'],
    ['proj.netlify.app', 'proj.netlify.app'],
    ['proj.vercel.app', 'proj.vercel.app'],
    ['proj.onrender.com', 'proj.onrender.com'],
    ['proj.fly.dev', 'proj.fly.dev'],
    ['proj.herokuapp.com', 'proj.herokuapp.com'],
    ['proj.replit.app', 'proj.replit.app'],
    ['proj.repl.co', 'proj.repl.co'],
    ['proj.glitch.me', 'proj.glitch.me'],
    ['proj.web.app', 'proj.web.app'],
    ['proj.firebaseapp.com', 'proj.firebaseapp.com'],
    ['proj.lovable.app', 'proj.lovable.app'],
    ['proj.bolt.new', 'proj.bolt.new'],
    ['proj.stackblitz.io', 'proj.stackblitz.io'],
    ['abcdef.supabase.co', 'abcdef.supabase.co'],
    ['proj.railway.app', 'proj.railway.app'],
    ['proj.b-cdn.net', 'proj.b-cdn.net'],
    ['something.on.aws', 'something.on.aws'],
    ['deep.sub.proj.pages.dev', 'proj.pages.dev'],
  ])('%s is shared hosting with registrable %s', (h, r) => {
    expect(domainInfo(h)).toMatchObject({ registrable: r, sharedHosting: true });
  });

  it('amazonaws.com hosts are each their own site (no shared parent)', () => {
    for (const h of [
      'abc123.execute-api.us-east-1.amazonaws.com',
      'bucket.s3.amazonaws.com',
      'bucket.s3.us-west-2.amazonaws.com',
      'bucket.s3-eu-west-1.amazonaws.com',
      'ec2-1-2-3-4.compute-1.amazonaws.com',
    ]) {
      expect(domainInfo(h)).toMatchObject({ registrable: h, sharedHosting: true });
    }
    expect(domainInfo('amazonaws.com')).toMatchObject({ registrable: null, sharedHosting: true });
    expect(domainInfo('s3.amazonaws.com').sharedHosting).toBe(true);
  });

  it('real-world hosts under the same platform are different registrable domains', () => {
    expect(registrableDomain('foo.myshopify.com')).not.toBe(registrableDomain('bar.myshopify.com'));
    expect(registrableDomain('a.execute-api.us-east-1.amazonaws.com')).not.toBe(
      registrableDomain('b.execute-api.us-east-1.amazonaws.com'),
    );
  });

  it('look-alike names are not shared hosting', () => {
    expect(domainInfo('www.github.com').sharedHosting).toBe(false);
    expect(domainInfo('mygithub.io.example.com').sharedHosting).toBe(false);
    expect(domainInfo('example.com').sharedHosting).toBe(false);
    expect(domainInfo('www.bbc.co.uk')).toMatchObject({
      registrable: 'bbc.co.uk',
      sharedHosting: false,
    });
  });
});
