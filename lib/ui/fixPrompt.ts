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

  if (actionable.length === 0) {
    lines.push('No actionable critical, high, medium, or low findings were reported in this scan.');
    lines.push(
      'Double-check server-side secrets, authentication, and authorization rules that a passive scan cannot observe.',
    );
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

  lines.push('');
  lines.push(
    'Instructions: Fix these issues starting with the highest severity without breaking existing app behavior. Keep secrets out of client bundles (move calls server-side if needed), and summarize each change so I can re-scan.',
  );

  return lines.join('\n');
}
