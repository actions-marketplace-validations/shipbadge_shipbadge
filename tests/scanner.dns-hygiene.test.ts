import { describe, expect, it, vi } from 'vitest';
import {
  analyzeDnsHygiene,
  createSystemDnsResolver,
  type DnsResolver,
  type MxRecord,
} from '../lib/scanner/rules/dnsHygiene';

const err = (code: string) => Object.assign(new Error(code), { code });

interface Zone {
  txt?: Record<string, string[][] | string>;
  mx?: MxRecord[] | string;
  caa?: unknown[] | string;
}
/** A fake resolver: a value, or an error code string. Missing names answer ENOTFOUND. */
function resolver(z: Zone, calls: string[] = []): DnsResolver {
  return {
    resolveTxt: async (n) => {
      calls.push(`txt ${n}`);
      const v = z.txt?.[n];
      if (v === undefined) throw err('ENOTFOUND');
      if (typeof v === 'string') throw err(v);
      return v;
    },
    resolveMx: async (n) => {
      calls.push(`mx ${n}`);
      if (typeof z.mx === 'string') throw err(z.mx);
      if (z.mx === undefined) throw err('ENODATA');
      return z.mx;
    },
    resolveCaa: async (n) => {
      calls.push(`caa ${n}`);
      if (typeof z.caa === 'string') throw err(z.caa);
      if (z.caa === undefined) throw err('ENODATA');
      return z.caa;
    },
  };
}
const ids = async (host: string, z: Zone, t?: number) =>
  (await analyzeDnsHygiene(host, resolver(z), t)).map((f) => f.ruleId).sort();

const MX: MxRecord[] = [{ exchange: 'mail.example.com', priority: 10 }];
const GOOD: Zone = {
  txt: { '_dmarc.example.com': [['v=DMARC1; p=reject']], 'example.com': [['v=spf1 -all']] },
  mx: MX,
  caa: [{ issue: 'letsencrypt.org' }],
};

describe('analyzeDnsHygiene', () => {
  it('a fully configured domain has no findings', async () => {
    expect(await ids('www.example.com', GOOD)).toEqual([]);
  });

  it('queries the registrable domain, in parallel', async () => {
    const calls: string[] = [];
    await analyzeDnsHygiene('a.b.example.co.uk', resolver(GOOD, calls));
    expect(calls.sort()).toEqual([
      'caa example.co.uk',
      'mx example.co.uk',
      'txt _dmarc.example.co.uk',
      'txt example.co.uk',
    ]);
  });

  it('missing DMARC is low', async () => {
    const f = await analyzeDnsHygiene(
      'example.com',
      resolver({ ...GOOD, txt: { 'example.com': [['v=spf1 -all']] } }),
    );
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ ruleId: 'dns.dmarc_missing', severity: 'low' });
  });

  it('DMARC p=none is low; quarantine/reject are fine; reassembles split TXT chunks', async () => {
    const withDmarc = (r: string[][]): Zone => ({
      ...GOOD,
      txt: { ...GOOD.txt, '_dmarc.example.com': r },
    });
    expect(await ids('example.com', withDmarc([['v=DMARC1; p=none; pct=100']]))).toEqual([
      'dns.dmarc_none',
    ]);
    expect(await ids('example.com', withDmarc([['v=DMARC1; ', 'P=None']]))).toEqual([
      'dns.dmarc_none',
    ]);
    expect(await ids('example.com', withDmarc([['v=DMARC1; p=quarantine']]))).toEqual([]);
    expect(
      await ids('example.com', withDmarc([['something else'], ['v=DMARC1; p=reject']])),
    ).toEqual([]);
    expect(await ids('example.com', withDmarc([['not dmarc']]))).toEqual(['dns.dmarc_missing']);
  });

  it('SPF missing with MX is low', async () => {
    const f = await analyzeDnsHygiene(
      'example.com',
      resolver({
        ...GOOD,
        txt: {
          '_dmarc.example.com': [['v=DMARC1; p=reject']],
          'example.com': [['google-site-verification=x']],
        },
      }),
    );
    expect(f.map((x) => [x.ruleId, x.severity])).toEqual([['dns.spf_missing', 'low']]);
  });

  it('SPF missing without MX is only an info note about v=spf1 -all', async () => {
    const f = await analyzeDnsHygiene(
      'example.com',
      resolver({ ...GOOD, mx: undefined, txt: { '_dmarc.example.com': [['v=DMARC1; p=reject']] } }),
    );
    expect(f.map((x) => [x.ruleId, x.severity])).toEqual([['dns.spf_no_mail', 'info']]);
    expect(f[0].remediation).toContain('v=spf1 -all');
  });

  it('no MX but SPF present: nothing; null MX counts as no mail', async () => {
    expect(await ids('example.com', { ...GOOD, mx: undefined })).toEqual([]);
    expect(
      await ids('example.com', {
        ...GOOD,
        mx: [{ exchange: '', priority: 0 }],
        txt: { '_dmarc.example.com': [['v=DMARC1; p=reject']] },
      }),
    ).toEqual(['dns.spf_no_mail']);
  });

  it('CAA missing is info', async () => {
    const f = await analyzeDnsHygiene('example.com', resolver({ ...GOOD, caa: undefined }));
    expect(f.map((x) => [x.ruleId, x.severity])).toEqual([['dns.caa_missing', 'info']]);
    expect(await ids('example.com', { ...GOOD, caa: [] })).toEqual(['dns.caa_missing']);
  });

  it('SERVFAIL, refused and timeout answers never produce a finding', async () => {
    for (const code of ['ESERVFAIL', 'ECONNREFUSED', 'ETIMEOUT', 'EREFUSED']) {
      expect(
        await ids('example.com', {
          txt: { '_dmarc.example.com': code, 'example.com': code },
          mx: code,
          caa: code,
        }),
      ).toEqual([]);
    }
  });

  it('a hanging lookup is cut off at the timeout and reports nothing', async () => {
    const hang: DnsResolver = {
      resolveTxt: () => new Promise(() => {}),
      resolveMx: () => new Promise(() => {}),
      resolveCaa: () => new Promise(() => {}),
    };
    const t0 = Date.now();
    expect(await analyzeDnsHygiene('example.com', hang, 80)).toEqual([]);
    expect(Date.now() - t0).toBeLessThan(500);
  });

  it('skips IP literals, single labels and shared-hosting hosts without any lookup', async () => {
    for (const host of [
      '127.0.0.1',
      'localhost',
      'my-app.vercel.app',
      'x.amplifyapp.com',
      'preview--x.amplify.app',
    ]) {
      const calls: string[] = [];
      expect(await analyzeDnsHygiene(host, resolver({}, calls))).toEqual([]);
      expect(calls).toEqual([]);
    }
  });
});

describe('deadline handling', () => {
  it('cancels the resolver when the deadline passes', async () => {
    const cancel = vi.fn();
    const hang: DnsResolver = {
      resolveTxt: () => new Promise(() => {}),
      resolveMx: () => new Promise(() => {}),
      resolveCaa: () => new Promise(() => {}),
      cancel,
    };
    expect(await analyzeDnsHygiene('example.com', hang, 50)).toEqual([]);
    expect(cancel).toHaveBeenCalled();
  });

  it('does not cancel when every lookup answers in time', async () => {
    const cancel = vi.fn();
    const r = { ...resolver(GOOD), cancel };
    await analyzeDnsHygiene('example.com', r);
    expect(cancel).not.toHaveBeenCalled();
  });

  it('a cancel() that throws cannot break the scan', async () => {
    const hang: DnsResolver = {
      resolveTxt: () => new Promise(() => {}),
      resolveMx: () => new Promise(() => {}),
      resolveCaa: () => new Promise(() => {}),
      cancel: () => {
        throw new Error('boom');
      },
    };
    expect(await analyzeDnsHygiene('example.com', hang, 30)).toEqual([]);
  });

  it('the system resolver is a dedicated Resolver with cancel (no network in tests)', async () => {
    const r = createSystemDnsResolver(200);
    expect(typeof r.cancel).toBe('function');
    expect(() => r.cancel?.()).not.toThrow();
    // The test setup makes every lookup fail like a SERVFAIL, which is "unknown": no finding.
    expect(await analyzeDnsHygiene('example.com', r, 200)).toEqual([]);
  });
});
