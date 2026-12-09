import { randomUUID } from 'node:crypto';
import dns from 'node:dns/promises';
import type { ScanFinding } from '../types';
import { domainInfo } from '../registrableDomain';

export const DNS_RULES = {
  dmarcMissing: { ruleId: 'dns.dmarc_missing', severity: 'low' },
  dmarcNone: { ruleId: 'dns.dmarc_none', severity: 'low' },
  spfMissing: { ruleId: 'dns.spf_missing', severity: 'low' },
  spfNoMail: { ruleId: 'dns.spf_no_mail', severity: 'info' },
  caaMissing: { ruleId: 'dns.caa_missing', severity: 'info' },
} as const;

/** Per-lookup time limit; the engine also caps it by what is left of the scan budget. */
export const DNS_LOOKUP_TIMEOUT_MS = 3_000;

export interface MxRecord {
  exchange: string;
  priority: number;
}
export interface DnsResolver {
  resolveTxt(name: string): Promise<string[][]>;
  resolveMx(name: string): Promise<MxRecord[]>;
  resolveCaa(name: string): Promise<unknown[]>;
  /** Abort lookups still in flight; called when the deadline passes. */
  cancel?(): void;
}

/**
 * A dedicated system resolver for one scan: one try per lookup, the given timeout, and `cancel()`
 * to drop lookups still in flight when the deadline passes. These lookups never touch the scanned
 * site.
 */
export function createSystemDnsResolver(timeoutMs: number = DNS_LOOKUP_TIMEOUT_MS): DnsResolver {
  const r = new dns.Resolver({ timeout: Math.max(1, Math.floor(timeoutMs)), tries: 1 });
  return {
    resolveTxt: (n) => r.resolveTxt(n),
    resolveMx: (n) => r.resolveMx(n),
    resolveCaa: (n) => r.resolveCaa(n),
    cancel: () => r.cancel(),
  };
}

type Lookup<T> = { state: 'ok'; value: T } | { state: 'absent' } | { state: 'unknown' };

/** NXDOMAIN or "no records of this type": the answer is "nothing there". */
const ABSENT_CODES = new Set(['ENODATA', 'ENOTFOUND', 'NXDOMAIN']);

/**
 * Run one lookup with a time limit. A definite "no such record" is `absent`; a timeout, SERVFAIL,
 * refused query or any other error is `unknown`, and an unknown answer never produces a finding
 * (we do not call a record missing when we could not find out).
 */
async function lookup<T>(
  run: () => Promise<T>,
  timeoutMs: number,
  cancel?: () => void,
): Promise<Lookup<T>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const value = await Promise.race([
      run(),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(Object.assign(new Error('DNS lookup timed out'), { code: 'ETIMEOUT' }));
          try {
            cancel?.(); // stop the query itself rather than leave it running after the deadline
          } catch {
            /* nothing left to cancel */
          }
        }, timeoutMs);
      }),
    ]);
    return { state: 'ok', value };
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    return typeof code === 'string' && ABSENT_CODES.has(code)
      ? { state: 'absent' }
      : { state: 'unknown' };
  } finally {
    clearTimeout(timer);
  }
}

const joinTxt = (records: string[][]): string[] =>
  records.slice(0, 50).map((chunks) => chunks.join('').slice(0, 2_000));

/** Value of `tag` in a DMARC record like "v=DMARC1; p=none; rua=...", lower-cased. */
function dmarcTag(record: string, tag: string): string | null {
  for (const part of record.split(';').slice(0, 30)) {
    const eq = part.indexOf('=');
    if (eq !== -1 && part.slice(0, eq).trim().toLowerCase() === tag) {
      return part
        .slice(eq + 1)
        .trim()
        .toLowerCase();
    }
  }
  return null;
}

/** Null MX (RFC 7505): the domain states it accepts no mail. */
const isNullMx = (mx: MxRecord[]) => mx.length === 1 && /^\.?$/.test(mx[0].exchange.trim());

function finding(
  rule: (typeof DNS_RULES)[keyof typeof DNS_RULES],
  title: string,
  description: string,
  evidence: string,
  remediation: string,
  domain: string,
): ScanFinding {
  return {
    id: randomUUID(),
    severity: rule.severity,
    category: 'misconfig',
    ruleId: rule.ruleId,
    title,
    description,
    evidence,
    location: domain,
    remediation,
  };
}

/**
 * Email and certificate-issuance DNS hygiene for the site's registrable domain, from four DNS
 * lookups run in parallel (DMARC TXT, apex MX, apex TXT for SPF, CAA). Nothing is sent to the
 * scanned site. Hosts on shared platforms (`*.vercel.app`) and IP literals are skipped: their
 * owners cannot publish these records.
 *
 * - `_dmarc.<domain>` missing, or `p=none` (monitor only): low.
 * - SPF missing: low, only when the domain has MX records. With no MX the domain receives no mail;
 *   an info note says a domain that sends no mail should publish `v=spf1 -all`.
 * - CAA missing: info, and costs no score (CAA is optional hardening for certificate issuance).
 * CAA and SPF are read at the registrable domain; CAA technically climbs from the host upward, so
 * a CAA set only on a subdomain is not seen (it is reported as missing at the apex).
 */
export async function analyzeDnsHygiene(
  hostname: string,
  resolver: DnsResolver,
  timeoutMs: number = DNS_LOOKUP_TIMEOUT_MS,
): Promise<ScanFinding[]> {
  const info = domainInfo(hostname);
  if (info.sharedHosting || !info.registrable || timeoutMs <= 0) return [];
  const domain = info.registrable;
  const cancel = resolver.cancel ? () => resolver.cancel?.() : undefined;

  const [dmarc, mx, txt, caa] = await Promise.all([
    lookup(() => resolver.resolveTxt(`_dmarc.${domain}`), timeoutMs, cancel),
    lookup(() => resolver.resolveMx(domain), timeoutMs, cancel),
    lookup(() => resolver.resolveTxt(domain), timeoutMs, cancel),
    lookup(() => resolver.resolveCaa(domain), timeoutMs, cancel),
  ]);
  const findings: ScanFinding[] = [];

  // DMARC
  if (dmarc.state === 'absent' || dmarc.state === 'ok') {
    const records =
      dmarc.state === 'ok' ? joinTxt(dmarc.value).filter((r) => /^\s*v=DMARC1\b/i.test(r)) : [];
    if (records.length === 0) {
      findings.push(
        finding(
          DNS_RULES.dmarcMissing,
          'No DMARC record',
          'Without DMARC, receiving mail servers cannot tell real mail from your domain from forged mail, so anyone can send email that appears to come from you.',
          `No DMARC TXT record at _dmarc.${domain}`,
          `Publish a TXT record at _dmarc.${domain}, starting with monitor mode: "v=DMARC1; p=none" with an rua= reporting address, then move to p=quarantine and p=reject once reports look clean.`,
          domain,
        ),
      );
    } else if (dmarcTag(records[0], 'p') === 'none') {
      findings.push(
        finding(
          DNS_RULES.dmarcNone,
          'DMARC policy is p=none (monitor only)',
          'The DMARC record asks receivers to take no action on forged mail, so spoofed email from your domain is still delivered.',
          `_dmarc.${domain}: p=none`,
          'After reviewing the aggregate reports, change the policy to p=quarantine and then p=reject.',
          domain,
        ),
      );
    }
  }

  // SPF / MX
  const hasMx = mx.state === 'ok' && mx.value.length > 0 && !isNullMx(mx.value);
  const noMail = mx.state === 'absent' || (mx.state === 'ok' && !hasMx);
  if (txt.state === 'absent' || txt.state === 'ok') {
    const spf =
      txt.state === 'ok' ? joinTxt(txt.value).filter((r) => /^\s*v=spf1(?:\s|$)/i.test(r)) : [];
    if (spf.length === 0) {
      if (hasMx) {
        findings.push(
          finding(
            DNS_RULES.spfMissing,
            'No SPF record',
            'The domain receives mail (it has MX records) but publishes no SPF record, so receivers cannot check which servers may send mail for it.',
            `MX records present, no v=spf1 TXT record at ${domain}`,
            `Publish a TXT record at ${domain} listing your senders, for example "v=spf1 include:_spf.your-mail-provider.example -all".`,
            domain,
          ),
        );
      } else if (noMail) {
        findings.push(
          finding(
            DNS_RULES.spfNoMail,
            'No SPF record (domain has no MX)',
            'This domain has no MX records, so it does not appear to receive mail, and no SPF record was found. A domain that sends no mail should still publish an SPF record that rejects everything, so it cannot be used to forge mail.',
            `No MX and no v=spf1 TXT record at ${domain}`,
            `If this domain sends no email, publish a TXT record at ${domain}: "v=spf1 -all" (and a DMARC record with p=reject).`,
            domain,
          ),
        );
      }
    }
  }

  // CAA
  if (caa.state === 'absent' || (caa.state === 'ok' && caa.value.length === 0)) {
    findings.push(
      finding(
        DNS_RULES.caaMissing,
        'No CAA record',
        'A CAA record limits which certificate authorities may issue certificates for your domain. It is optional hardening, not a vulnerability.',
        `No CAA record at ${domain}`,
        `Publish a CAA record at ${domain} naming your CA, for example: 0 issue "letsencrypt.org" (use your CA's identifier).`,
        domain,
      ),
    );
  }
  return findings;
}
