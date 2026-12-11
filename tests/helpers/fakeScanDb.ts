import type {
  InterestChoice,
  BeginArgs,
  BeginResult,
  FinishArgs,
  ScanDb,
  ShareCreateArgs,
  ShareCreateResult,
  SharedReportRow,
} from '../../lib/server/db';
import { DbUnavailableError } from '../../lib/server/db';

/**
 * In-memory stand-in for the Postgres functions, with the same decisions as scan_begin /
 * scan_finish (the real SQL is covered by tests/migration.sql.test.ts and the live preview checks).
 */
export class FakeScanDb implements ScanDb {
  quota = new Map<string, { scans: number; requests: number }>();
  globalScans = 0;
  requests = new Map<
    string,
    { host: string; ipKey: string; wideKey: string; done: boolean; targetCounted: boolean }
  >();
  cache = new Map<string, { report: unknown; at: number }>();
  /** Per-network scans (the wide bucket). */
  wide = new Map<string, number>();
  /** Shared reports by id, and shares created per client (the daily counter). */
  shared = new Map<string, SharedReportRow>();
  shares = new Map<string, number>();
  /** Live scans per target today (the per-target cap counter) and when each live scan started (for "popular"). */
  targetScans = new Map<string, number>();
  liveStarts = new Map<string, { t: number; wide: string }[]>();
  /** When each capped target last let its hourly trickle scan through. */
  trickleAt = new Map<string, number>();
  /** Anonymous interest: clients counted today, and the day's total. */
  interestClients = new Set<string>();
  interestTotal = 0;
  interestCalls: { ipKey: string; wideKey: string; choice: InterestChoice; dailyCap: number }[] =
    [];
  interestDaysAsked = 0;
  calls: {
    begin: BeginArgs[];
    finish: FinishArgs[];
    maintenance: number;
    releaseAbandoned: number;
    shareCreate: ShareCreateArgs[];
    shareGet: string[];
    shareDelete: string[];
  } = {
    begin: [],
    finish: [],
    maintenance: 0,
    releaseAbandoned: 0,
    shareCreate: [],
    shareGet: [],
    shareDelete: [],
  };
  /** Set to make every call fail the way an unavailable database does. */
  failWith: Error | null = null;
  now = () => Date.now();
  private seq = 0;

  async begin(a: BeginArgs): Promise<BeginResult> {
    this.calls.begin.push(a);
    if (this.failWith) throw this.failWith;
    const retryAfter = 3600;
    const now = this.now();
    const row = this.quota.get(a.ipKey) ?? { scans: 0, requests: 0 };
    this.quota.set(a.ipKey, row);
    row.requests += 1;
    if (row.requests > a.requestCeiling) return { decision: 'request_ceiling', retryAfter };
    const hit = this.cache.get(`${a.host}|${a.mode}`);
    const fresh = (maxSec: number) => !!hit && now - hit.at < maxSec * 1000;
    const cached = (): BeginResult => ({
      decision: 'cache_hit',
      report: hit!.report,
      cachedAt: new Date(hit!.at).toISOString(),
      retryAfter: 0,
    });
    if (a.cacheTtlSec > 0) {
      if (fresh(a.cacheTtlSec)) return cached();
      // popular: 3 or more different networks live-scanned it in the last hour
      const networks = new Set(
        (this.liveStarts.get(a.host) ?? []).filter((l) => now - l.t < 3_600_000).map((l) => l.wide),
      );
      if (
        a.popularTtlSec &&
        a.popularTtlSec > a.cacheTtlSec &&
        networks.size >= 3 &&
        fresh(a.popularTtlSec)
      )
        return cached();
    }
    const apply = !!a.targetCap && !a.targetExempt;
    const capped = apply && (this.targetScans.get(a.host) ?? 0) >= a.targetCap!;
    const staleRow = hit && a.staleMaxSec && now - hit.at < a.staleMaxSec * 1000 ? hit : undefined;
    const stale = (): BeginResult => ({
      decision: 'target_cap',
      ...(staleRow
        ? { report: staleRow.report, cachedAt: new Date(staleRow.at).toISOString() }
        : {}),
      retryAfter,
    });
    if (capped && staleRow && now - staleRow.at < 3_600_000) return stale();
    if (row.scans >= a.dailyLimit)
      return capped && staleRow ? stale() : { decision: 'daily_limit', retryAfter };
    if ((this.wide.get(a.wideKey) ?? 0) >= a.wideLimit)
      return capped && staleRow ? stale() : { decision: 'daily_limit', retryAfter };
    let counted = false;
    if (apply) {
      const dayStart = new Date(now).setUTCHours(0, 0, 0, 0);
      const mine = (this.liveStarts.get(a.host) ?? []).filter(
        (l) => l.wide === a.wideKey && l.t >= dayStart,
      ).length;
      if (mine >= 3) return stale();
      if ((this.targetScans.get(a.host) ?? 0) >= a.targetCap!) {
        const last = this.trickleAt.get(a.host);
        const old = !staleRow || now - staleRow.at >= 3_600_000;
        if (a.staleMaxSec && old && (last === undefined || now - last >= 3_600_000)) {
          this.trickleAt.set(a.host, now); // the trickle: one live scan, not a counted slot
        } else {
          return stale();
        }
      } else {
        counted = true;
      }
    }
    if (this.globalScans >= a.globalCap) return { decision: 'global_cap', retryAfter };
    if (counted) this.targetScans.set(a.host, (this.targetScans.get(a.host) ?? 0) + 1);
    this.liveStarts.set(a.host, [
      ...(this.liveStarts.get(a.host) ?? []),
      { t: now, wide: a.wideKey },
    ]);
    this.globalScans += 1;
    row.scans += 1;
    this.wide.set(a.wideKey, (this.wide.get(a.wideKey) ?? 0) + 1);
    const scanId = `scan-${++this.seq}`;
    this.requests.set(scanId, {
      host: a.host,
      ipKey: a.ipKey,
      wideKey: a.wideKey,
      done: false,
      targetCounted: counted,
    });
    return { decision: 'allowed', scanId, retryAfter: 0 };
  }

  /** Per-network and global share counters (the wide bucket and the whole service). */
  sharesWide = new Map<string, number>();
  sharesGlobal = 0;
  /** Scan id each shared report was made from, for dedupe. */
  private sharedScan = new Map<string, string>();

  async shareCreate(a: ShareCreateArgs): Promise<ShareCreateResult> {
    this.calls.shareCreate.push(a);
    if (this.failWith) throw this.failWith;
    const hit = this.cache.get(`${a.host}|quick`);
    if (
      !hit ||
      typeof hit.report !== 'object' ||
      hit.report === null ||
      this.now() - hit.at > a.maxAgeSec * 1000
    ) {
      return { decision: 'not_found' };
    }
    const cachedScanId = (hit.report as { meta?: { scanId?: string } }).meta?.scanId;
    if (cachedScanId !== a.scanId) return { decision: 'replaced' };
    for (const [id, row] of this.shared) {
      if (
        row.host === a.host &&
        this.sharedScan.get(id) === a.scanId &&
        Date.parse(row.expiresAt) > this.now()
      ) {
        return { decision: 'created', id, expiresAt: row.expiresAt, existing: true };
      }
    }
    const n = (this.shares.get(a.ipKey) ?? 0) + 1;
    this.shares.set(a.ipKey, n);
    const w = (this.sharesWide.get(a.wideKey) ?? 0) + 1;
    this.sharesWide.set(a.wideKey, w);
    this.sharesGlobal += 1;
    if (n > a.clientCap || w > a.wideCap || this.sharesGlobal > a.globalCap) {
      return { decision: 'daily_limit', retryAfter: 3600 };
    }
    const report = structuredClone(hit.report) as {
      meta?: Record<string, unknown>;
      findings?: Record<string, unknown>[];
    };
    if (report.meta) delete report.meta.scanId;
    // The real function masks secret findings in SQL; the same rule here.
    report.findings = (report.findings ?? []).map((f) =>
      f.category === 'secret'
        ? {
            ...f,
            location: undefined,
            evidence: 'Secret detected in a client-side bundle. Location hidden in shared reports.',
          }
        : f,
    );
    const createdAt = new Date(this.now());
    const expiresAt = new Date(this.now() + a.ttlDays * 86_400_000);
    this.shared.set(a.id, {
      host: a.host,
      createdAt: createdAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      report,
    });
    this.sharedScan.set(a.id, a.scanId);
    return { decision: 'created', id: a.id, expiresAt: expiresAt.toISOString(), existing: false };
  }

  async shareDelete(id: string): Promise<boolean> {
    this.calls.shareDelete.push(id);
    if (this.failWith) throw this.failWith;
    return this.shared.delete(id);
  }

  async shareGet(id: string): Promise<SharedReportRow | null> {
    this.calls.shareGet.push(id);
    if (this.failWith) throw this.failWith;
    const row = this.shared.get(id);
    return row && Date.parse(row.expiresAt) > this.now() ? row : null;
  }

  async finish(a: FinishArgs): Promise<void> {
    this.calls.finish.push(a);
    if (this.failWith) throw this.failWith;
    const r = this.requests.get(a.scanId);
    if (!r || r.done) return;
    r.done = true;
    if (a.refund) {
      const row = this.quota.get(r.ipKey);
      if (row && row.scans > 0) row.scans -= 1;
      if (this.globalScans > 0) this.globalScans -= 1;
      const t = this.targetScans.get(r.host);
      if (r.targetCounted && t) this.targetScans.set(r.host, t - 1);
      this.wide.set(r.wideKey, Math.max(0, (this.wide.get(r.wideKey) ?? 0) - 1));
    } else if (a.status === 200 && a.report) {
      this.cache.set(`${r.host}|quick`, { report: a.report, at: this.now() });
    }
  }

  /** Anonymous answers: clients and networks counted today, and the day's totals. */
  interestWide = new Map<string, number>();
  interestYes = 0;
  interestNo = 0;

  async interestCount(
    ipKey: string,
    wideKey: string,
    choice: InterestChoice,
    dailyCap: number,
  ): Promise<'counted' | 'duplicate' | 'capped'> {
    if (this.failWith) throw this.failWith;
    this.interestCalls.push({ ipKey, wideKey, choice, dailyCap });
    if (this.interestClients.has(ipKey)) return 'duplicate';
    if ((this.interestWide.get(wideKey) ?? 0) >= 2) return 'duplicate';
    if (this.interestTotal >= dailyCap) return 'capped';
    this.interestClients.add(ipKey);
    this.interestWide.set(wideKey, (this.interestWide.get(wideKey) ?? 0) + 1);
    this.interestTotal += 1;
    if (choice === 'team') this.interestYes += 1;
    else this.interestNo += 1;
    return 'counted';
  }

  async interestDaily(days: number): Promise<{ day: string; yes: number; no: number }[]> {
    if (this.failWith) throw this.failWith;
    this.interestDaysAsked = days;
    return [
      {
        day: new Date(this.now()).toISOString().slice(0, 10),
        yes: this.interestYes,
        no: this.interestNo,
      },
    ];
  }

  /** How many abandoned scans the fake still holds; each releaseAbandoned() frees one. */
  abandoned = 0;
  async releaseAbandoned(): Promise<boolean> {
    this.calls.releaseAbandoned += 1;
    if (this.failWith) throw this.failWith;
    if (this.abandoned <= 0) return false;
    this.abandoned -= 1;
    return true;
  }

  async maintenance(): Promise<Record<string, number>> {
    this.calls.maintenance += 1;
    if (this.failWith) throw this.failWith;
    return {
      abandoned: 0,
      quota_day: 0,
      global_day: 0,
      scan_request: 0,
      scan_cache: 0,
      shared_report: 0,
    };
  }
}

export const unavailable = () => new DbUnavailableError('scan_begin timed out after 10000ms');
