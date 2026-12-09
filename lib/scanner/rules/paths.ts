import { randomUUID } from 'node:crypto';
import type { ScanFinding } from '../types';
import { sanitizeEvidenceText } from '../redact';
import { redactKnownSecrets } from './secrets';

interface PathProbe {
  path: string;
  title: string;
  severity: ScanFinding['severity'];
  category: ScanFinding['category'];
  remediation: string;
  /** Snippets that suggest a real hit (not a generic SPA) */
  positiveSignals?: RegExp[];
  maxBytes?: number;
}

/** The high-signal paths a quick scan requests; deep scans request every probe. */
export const QUICK_PATH_PROBES: readonly string[] = ['/.env', '/.git/HEAD', '/health'];

export const SENSITIVE_PATH_PROBES: PathProbe[] = [
  {
    path: '/.env',
    title: 'Environment file exposed',
    severity: 'critical',
    category: 'exposed_path',
    remediation: 'Block web access to .env; use platform secrets and never commit env files.',
    positiveSignals: [/=\s*['"]?[A-Za-z0-9_]+['"]?/],
  },
  {
    path: '/.git/HEAD',
    title: 'Git repository exposed',
    severity: 'critical',
    category: 'exposed_path',
    remediation: 'Disable .git exposure in the web server; verify deploy artifacts exclude .git.',
    positiveSignals: [/^ref: refs\//m],
  },
  {
    path: '/.env.local',
    title: '.env.local exposed',
    severity: 'critical',
    category: 'exposed_path',
    remediation: 'Remove env files from static hosting roots.',
    positiveSignals: [/=\s*/],
  },
  {
    path: '/.env.production',
    title: '.env.production exposed',
    severity: 'critical',
    category: 'exposed_path',
    remediation: 'Use CI/CD secrets instead of shipping production env files.',
    positiveSignals: [/=\s*/],
  },
  {
    path: '/backup.zip',
    title: 'Backup archive exposed',
    severity: 'high',
    category: 'exposed_path',
    remediation: 'Remove backup archives from the public web root.',
  },
  {
    path: '/dump.sql',
    title: 'Database dump exposed',
    severity: 'critical',
    category: 'exposed_path',
    remediation: 'Delete public SQL dumps and restrict database exports.',
    positiveSignals: [/CREATE TABLE|INSERT INTO/i],
  },
  {
    path: '/health',
    title: 'Verbose health endpoint',
    severity: 'medium',
    category: 'info_disclosure',
    remediation: 'Return only status/timestamp publicly; move diagnostics behind auth.',
    positiveSignals: [/checks|memory|database|secretLength|platformWallet/i],
  },
  {
    path: '/api/health',
    title: 'API health leak',
    severity: 'medium',
    category: 'info_disclosure',
    remediation: 'Slim health responses and avoid internal config in public probes.',
    positiveSignals: [/checks|memory|environment/i],
  },
  {
    path: '/debug',
    title: 'Debug endpoint reachable',
    severity: 'high',
    category: 'info_disclosure',
    remediation: 'Disable debug routes in production builds.',
  },
  {
    path: '/config.json',
    title: 'Config file exposed',
    severity: 'high',
    category: 'exposed_path',
    remediation: 'Do not serve configuration JSON publicly; use server-side config.',
    positiveSignals: [/apiKey|secret|password|private/i],
  },
];

const ENV_LINE_RE = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{0,60})\s*=\s*\S/;
const HTML_RE = /^\s*<(?:!doctype|html|head|body)\b/i;
const MAX_BODY_INSPECT = 64_000;
const MAX_ENV_NAMES_SHOWN = 8;

/** SPA fallbacks answer 200 with index.html for any path; such bodies are not file leaks. */
export function looksLikeHtml(body: string): boolean {
  return HTML_RE.test(body.slice(0, 512));
}

function envLikeNames(body: string): string[] {
  const names: string[] = [];
  for (const line of body.slice(0, MAX_BODY_INSPECT).split(/\r?\n/)) {
    const m = ENV_LINE_RE.exec(line);
    if (m) names.push(m[1]);
  }
  return names;
}

/**
 * Evidence is a description of the hit, never a copy of the body: status, size and (for env-like files)
 * the variable NAMES. Values are never included. Everything passes through the sanitizer and the
 * known-secret redactor as a last guard.
 */
function describeHit(probe: PathProbe, status: number, body: string): string {
  const base = `HTTP ${status}, ${body.length} bytes`;
  let detail = '';
  if (probe.path.startsWith('/.env')) {
    const names = envLikeNames(body);
    const shown = names.slice(0, MAX_ENV_NAMES_SHOWN).join(', ');
    const more =
      names.length > MAX_ENV_NAMES_SHOWN ? `, +${names.length - MAX_ENV_NAMES_SHOWN} more` : '';
    detail = `; env-like file with ${names.length} KEY=value line${names.length === 1 ? '' : 's'}${
      names.length ? ` (names: ${shown}${more}; values hidden)` : ''
    }`;
  } else if (probe.path === '/.git/HEAD') {
    const ref = /^ref:\s*(refs\/[A-Za-z0-9_.\/-]{1,100})/m.exec(body);
    detail = ref ? `; ${ref[0].split(/\s+/).join(' ')}` : '';
  } else {
    detail = '; body content not stored';
  }
  return redactKnownSecrets(sanitizeEvidenceText(`${base}${detail}`, 280));
}

const HTML_CONTENT_TYPE_RE = /\btext\/html\b/i;
const ZIP_CONTENT_TYPE_RE = /\bapplication\/(?:zip|x-zip-compressed|octet-stream)\b/i;

export function evaluatePathProbe(
  probe: PathProbe,
  status: number,
  bodySnippet: string,
  fullUrl: string,
  contentType?: string,
): ScanFinding | null {
  if (status < 200 || status >= 400) return null;

  // An SPA fallback serves index.html (200 OK) for any unknown path; never treat HTML as an exposed file or endpoint.
  if (looksLikeHtml(bodySnippet) || (contentType && HTML_CONTENT_TYPE_RE.test(contentType))) {
    return null;
  }

  if (probe.path.startsWith('/.env') && envLikeNames(bodySnippet).length === 0) {
    return null;
  }

  if (
    probe.path === '/backup.zip' &&
    !bodySnippet.startsWith('PK\x03\x04') &&
    !(contentType && ZIP_CONTENT_TYPE_RE.test(contentType))
  ) {
    return null;
  }

  if (probe.path === '/config.json' && !/^\s*[\[{]/.test(bodySnippet)) {
    return null;
  }

  if (probe.positiveSignals && probe.positiveSignals.length > 0) {
    const hit = probe.positiveSignals.some((rx) => rx.test(bodySnippet));
    if (!hit) return null;
  } else if (bodySnippet.length < 8) {
    return null;
  }

  return {
    id: randomUUID(),
    severity: probe.severity,
    category: probe.category,
    title: probe.title,
    description: `GET ${probe.path} returned HTTP ${status} with a non-trivial body.`,
    evidence: describeHit(probe, status, bodySnippet),
    location: fullUrl,
    remediation: probe.remediation,
  };
}
