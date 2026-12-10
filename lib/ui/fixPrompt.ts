import { scoreToGrade } from '@/lib/ui/grade';
import type { ScanFinding, ScanReport, Severity } from '@/lib/ui/types';

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function compareFindings(a: ScanFinding, b: ScanFinding): number {
  return (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
}

/** Failing and warning AI-readiness checks (agent exposure), or nothing when all pass or n/a. */
function aiReadinessLines(report: ScanReport): string[] {
  const ai = report.aiReadiness;
  if (!ai) return [];
  const todo = ai.checks.filter((c) => c.status === 'fail' || c.status === 'warn');
  if (todo.length === 0) return [];
  const lines = [
    `AI-readiness (what AI agents can see on this site): ${ai.score}/100. Checks to fix (${todo.length}), failures first:`,
    '',
  ];
  [...todo]
    .sort((a, b) => (a.status === b.status ? 0 : a.status === 'fail' ? -1 : 1))
    .forEach((c, i) => {
      lines.push(`${i + 1}. [${c.status.toUpperCase()}] ${c.label}`);
      lines.push(`   Fix: ${c.detail}`);
      if (c.evidence) lines.push(`   Seen: ${c.evidence}`);
    });
  return lines;
}

/**
 * Build a concise, copy-paste-ready remediation prompt for AI coding tools (Cursor, Claude Code,
 * Lovable, Bolt, v0). Only redacted report data is included — never plaintext secrets.
 */
export function buildAiFixPrompt(report: ScanReport): string {
  const { meta, summary, tls } = report;
  const grade = scoreToGrade(summary.score);
  const redirected =
    Boolean(meta.scannedUrl) && meta.scannedUrl !== meta.targetUrl ? meta.scannedUrl : null;

  const sorted = [...report.findings].sort(compareFindings);
  const actionable = sorted.filter((f) => f.severity !== 'info');

  const lines: string[] = [
    `Fix the security exposure findings from this Deploylens passive scan of ${meta.targetUrl}.`,
  ];

  if (redirected) {
    lines.push(`Scanned URL after redirect: ${redirected}`);
  }

  lines.push(`Exposure score: ${summary.score}/100 (Grade ${grade}, ${meta.mode} scan).`);

  if (tls) {
    const pqText = tls.pqHybrid === true ? 'yes' : tls.pqHybrid === false ? 'no' : 'not tested';
    const parts = [
      tls.version ? `TLS: ${tls.version}` : null,
      `PQ hybrid: ${pqText}`,
      tls.keyExchangeGroup ? `group: ${tls.keyExchangeGroup}` : null,
    ].filter(Boolean);
    if (parts.length > 0) lines.push(parts.join(' · '));
  }

  if (meta.partial?.message) {
    lines.push(`Note: ${meta.partial.message}`);
  }

  lines.push('');

  const aiLines = aiReadinessLines(report);

  if (actionable.length === 0) {
    lines.push('No actionable critical, high, medium, or low findings were reported in this scan.');
    lines.push(
      'Double-check server-side secrets, authentication, and authorization rules that a passive scan cannot observe.',
    );
    if (aiLines.length > 0) lines.push('', ...aiLines);
    return lines.join('\n');
  }

  lines.push(`Findings to fix (${actionable.length}), ranked by severity:`);
  lines.push('');

  actionable.forEach((f, i) => {
    const loc = f.location
      ? ` (${f.category.replace(/_/g, ' ')} · ${f.location})`
      : ` (${f.category.replace(/_/g, ' ')})`;
    lines.push(`${i + 1}. [${f.severity.toUpperCase()}] ${f.title}${loc}`);
    lines.push(`   Why: ${f.description}`);
    if (f.evidence) lines.push(`   Evidence: ${f.evidence}`);
    lines.push(`   Fix: ${f.remediation}`);
  });

  if (aiLines.length > 0) lines.push('', ...aiLines);

  lines.push('');
  lines.push(
    'Instructions: Fix these issues starting with the highest severity without breaking existing app behavior. Keep secrets out of client bundles (move calls server-side if needed), and summarize each change so I can re-scan.',
  );

  return lines.join('\n');
}

interface PromptItem {
  rank: number;
  tag: string;
  title: string;
  where: string;
  why?: string;
  evidence?: string;
  fix: string;
}

/** An AI-readiness check is ranked with the security findings: a failure counts as high, a warning as medium. */
const AI_STATUS_RANK = { fail: SEVERITY_RANK.high, warn: SEVERITY_RANK.medium } as const;

/**
 * One prompt that covers every finding of a report: the security findings and the AI-readiness
 * checks to fix, in a single list ordered by severity (critical first; an AI-readiness failure
 * ranks as high and a warning as medium; ties keep security findings first). Uses the same
 * redacted report data as buildAiFixPrompt.
 */
export function buildAllFixPrompts(report: ScanReport): string {
  const { meta, summary } = report;
  const grade = scoreToGrade(summary.score);
  const ai = report.aiReadiness;

  const items: PromptItem[] = [
    ...[...report.findings]
      .filter((f) => f.severity !== 'info')
      .map<PromptItem>((f) => ({
        rank: SEVERITY_RANK[f.severity] ?? 99,
        tag: f.severity.toUpperCase(),
        title: f.title,
        where: `security · ${f.category.replace(/_/g, ' ')}${f.location ? ` · ${f.location}` : ''}`,
        why: f.description,
        evidence: f.evidence,
        fix: f.remediation,
      })),
    ...(ai?.checks ?? [])
      .filter((c) => c.status === 'fail' || c.status === 'warn')
      .map<PromptItem>((c) => ({
        rank: AI_STATUS_RANK[c.status as 'fail' | 'warn'],
        tag: c.status === 'fail' ? 'HIGH' : 'MEDIUM',
        title: c.label,
        where: 'AI-readiness',
        evidence: c.evidence,
        fix: c.detail,
      })),
  ].sort((a, b) => a.rank - b.rank); // Array.prototype.sort is stable: security stays first on a tie

  const scores = [`Security exposure score ${summary.score}/100 (Grade ${grade})`];
  if (ai) scores.push(`AI-readiness score ${ai.score}/100`);

  const lines: string[] = [
    `Fix everything Deploylens found in its passive scan of ${meta.targetUrl}: security exposure and AI-readiness together.`,
    `${scores.join(' · ')} · ${meta.mode} scan.`,
  ];
  if (meta.partial?.message) lines.push(`Note: ${meta.partial.message}`);
  lines.push('');

  if (items.length === 0) {
    lines.push('No security findings or AI-readiness checks need fixing in this scan.');
    lines.push(
      'Double-check server-side secrets, authentication, and authorization rules that a passive scan cannot observe.',
    );
    return lines.join('\n');
  }

  lines.push(`Items to fix (${items.length}), ranked by severity:`, '');
  items.forEach((item, i) => {
    lines.push(`${i + 1}. [${item.tag}] ${item.title} (${item.where})`);
    if (item.why) lines.push(`   Why: ${item.why}`);
    if (item.evidence) lines.push(`   Evidence: ${item.evidence}`);
    lines.push(`   Fix: ${item.fix}`);
  });
  lines.push('');
  lines.push(
    'Instructions: Fix these in order, highest severity first, without breaking existing app behavior. Keep secrets out of client bundles (move calls server-side if needed), and summarize each change so I can re-scan.',
  );
  return lines.join('\n');
}
