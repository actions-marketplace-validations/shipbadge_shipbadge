import { SCANNER_USER_AGENT } from '../identity';
import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { scanTextForSecrets } from './secrets';

/** Severities of the backend findings, read by the methodology page. */
export const BACKEND_SEVERITY = {
  signal: 'info',
  rlsRows: 'high',
  rlsResponded: 'medium',
} as const;

export interface BackendSignals {
  supabaseUrl?: string;
  supabaseAnonKey?: string;
  firebaseApiKey?: string;
  firebaseProjectId?: string;
}

const SUPABASE_URL_RE = /https:\/\/[a-z0-9]+\.supabase\.co/gi;
const SUPABASE_ANON_RE =
  /(?:supabaseAnonKey|SUPABASE_ANON_KEY|anon[_-]?key)\s*[=:]\s*['"](eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)['"]/gi;
const FIREBASE_CONFIG_RE = /firebaseConfig\s*=\s*\{([^}]{20,800})\}/gi;
const FIREBASE_API_KEY_RE = /apiKey\s*:\s*['"]([A-Za-z0-9_-]{20,})['"]/gi;

export function detectBackendSignals(htmlAndScripts: string): BackendSignals {
  const signals: BackendSignals = {};
  const supaUrl = htmlAndScripts.match(SUPABASE_URL_RE);
  if (supaUrl?.[0]) signals.supabaseUrl = supaUrl[0];

  SUPABASE_ANON_RE.lastIndex = 0;
  const anon = SUPABASE_ANON_RE.exec(htmlAndScripts);
  if (anon?.[1]) signals.supabaseAnonKey = anon[1];

  FIREBASE_CONFIG_RE.lastIndex = 0;
  const fb = FIREBASE_CONFIG_RE.exec(htmlAndScripts);
  if (fb?.[1]) {
    FIREBASE_API_KEY_RE.lastIndex = 0;
    const key = FIREBASE_API_KEY_RE.exec(fb[1]);
    if (key?.[1]) signals.firebaseApiKey = key[1];
    const proj = /projectId\s*:\s*['"]([^'"]+)['"]/.exec(fb[1]);
    // A Firebase project id is 6-30 lowercase letters, digits and hyphens; anything else is dropped.
    if (proj?.[1] && /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(proj[1])) {
      signals.firebaseProjectId = proj[1];
    }
  }

  return signals;
}

export function findingsFromBackendSignals(signals: BackendSignals, source: string): ScanFinding[] {
  const findings: ScanFinding[] = [];

  if (signals.supabaseAnonKey) {
    findings.push({
      id: randomUUID(),
      severity: BACKEND_SEVERITY.signal,
      category: 'misconfig',
      title: 'Supabase anon key in client bundle',
      description:
        'Supabase anon keys are expected in frontends but must be paired with Row Level Security.',
      evidence:
        'Detected anon JWT in page/scripts (value redacted in secret findings if service_role).',
      location: source,
      remediation: 'Enable RLS on all tables; never ship service_role to the client.',
    });
    findings.push(
      ...scanTextForSecrets(signals.supabaseAnonKey, source).filter((f) =>
        f.title.includes('service'),
      ),
    );
  }

  if (signals.firebaseApiKey) {
    findings.push({
      id: randomUUID(),
      severity: BACKEND_SEVERITY.signal,
      category: 'misconfig',
      title: 'Firebase web API key in client',
      description:
        'Firebase API keys are public identifiers but must have API restrictions in Google Cloud.',
      evidence: `projectId=${signals.firebaseProjectId || 'unknown'}`,
      location: source,
      remediation: 'Restrict the key by HTTP referrer and enforce Firebase Security Rules.',
    });
  }

  return findings;
}

/**
 * Safe read-only probe: OPTIONS/HEAD on rest root + count-only style check without pulling row data.
 * Uses Prefer: count=exact and Range: 0-0 when supported.
 *
 * TODO(deep mode): the engine calls this with the plain global `fetch`, not the pinned-IP path in
 * fetcher.ts, so it resolves DNS again and is open to DNS rebinding. It only runs in deep mode,
 * which is not enabled. Route it through the pinned fetcher before deep mode ships.
 */
export async function probeSupabaseRls(
  supabaseUrl: string,
  anonKey: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<ScanFinding | null> {
  const restBase = supabaseUrl.replace(/\/$/, '') + '/rest/v1/';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(restBase, {
      method: 'GET',
      headers: {
        apikey: anonKey,
        Authorization: `Bearer ${anonKey}`,
        'User-Agent': SCANNER_USER_AGENT,
        Accept: 'application/json',
        Prefer: 'count=exact',
        Range: '0-0',
      },
      signal: controller.signal,
      redirect: 'manual',
    });
    clearTimeout(timer);

    const contentRange = res.headers.get('content-range') || '';
    const countMatch = /\/(\d+)$/.exec(contentRange);
    const count = countMatch ? parseInt(countMatch[1], 10) : null;

    if (res.status === 200 && count !== null && count > 0) {
      return {
        id: randomUUID(),
        severity: BACKEND_SEVERITY.rlsRows,
        category: 'misconfig',
        title: 'Supabase REST may expose rows without RLS',
        description:
          'Anonymous key returned data with a positive row count on the REST root probe.',
        evidence: `HTTP ${res.status}, content-range hint count=${count} (no row bodies stored).`,
        location: restBase,
        remediation: 'Enable RLS on exposed tables and verify policies deny anon SELECT.',
      };
    }

    if (res.status === 401 || res.status === 403) {
      return null;
    }

    if (res.status === 200 && !contentRange) {
      return {
        id: randomUUID(),
        severity: BACKEND_SEVERITY.rlsResponded,
        category: 'misconfig',
        title: 'Supabase REST responded to anonymous probe',
        description: 'REST endpoint accepted the anon key; verify RLS policies manually.',
        evidence: `HTTP ${res.status} on REST root probe.`,
        location: restBase,
        remediation: 'Audit RLS policies and disable public schemas not intended for browsers.',
      };
    }
  } catch {
    // ignore probe failures
  } finally {
    clearTimeout(timer);
  }
  return null;
}
