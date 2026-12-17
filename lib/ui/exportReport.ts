import { scoreToGrade } from '@/lib/ui/grade';
import { buildAllFixPrompts } from '@/lib/ui/fixPrompt';
import type { ScanReport, Severity } from '@/lib/ui/types';

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** The site name for file names and headings: the host of the scanned URL. */
export function reportHost(report: ScanReport): string {
  try {
    return new URL(report.meta.targetUrl).host;
  } catch {
    return 'report';
  }
}

/** `shipbadge-example.com.md`: letters, digits, dots and dashes only. */
export function reportFilename(report: ScanReport, ext: 'md' | 'json'): string {
  return `shipbadge-${reportHost(report).replace(/[^a-z0-9.-]/gi, '-')}.${ext}`;
}

/** The report object as pretty JSON (the same data the API returned). */
export function reportToJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

/** Text inside a table-free Markdown line: keep it on one line. */
const oneLine = (text: string) => text.replace(/\s+/g, ' ').trim();

/** Escape characters that make a link or HTML in Markdown, for text that came from a scanned site. */
const esc = (text: string) => oneLine(text).replace(/[\\[\]()<>`]/g, '\\$&');

/** A fenced block that cannot be closed early by the text inside it. */
function fence(text: string): string[] {
  const longest = Math.max(2, ...(text.match(/`+/g) ?? []).map((m) => m.length));
  const ticks = '`'.repeat(longest + 1);
  return [ticks + 'text', text, ticks];
}

/** The notice at the top of a sample report's Markdown export. */
export const SAMPLE_MARKDOWN_NOTICE =
  '> **Sample report with made-up findings.** No scan of this site was run, so nothing below is a real result, and there is no fix prompt.';

export interface MarkdownOptions {
  /** The made-up sample report: labelled as such, and without the fix prompt. */
  sample?: boolean;
}

/**
 * A readable Markdown report: scores, findings with fixes, AI-readiness, TLS and the combined fix
 * prompt. A sample report gets a notice at the top and no fix prompt.
 */
export function reportToMarkdown(report: ScanReport, options: MarkdownOptions = {}): string {
  const { meta, summary, tls, aiReadiness: ai } = report;
  const grade = scoreToGrade(summary.score);
  const findings = [...report.findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );

  const lines: string[] = options.sample
    ? [`# Shipbadge sample report: ${reportHost(report)}`, '', SAMPLE_MARKDOWN_NOTICE]
    : [`# Shipbadge report: ${reportHost(report)}`];
  lines.push(
    '',
    `- Scanned: ${meta.completedAt} (${meta.mode} scan, ${meta.pagesFetched} pages)`,
    `- Security exposure score: **${summary.score}/100** (Grade ${grade})`,
  );
  if (ai) lines.push(`- AI-readiness score: **${ai.score}/100**`);
  lines.push(
    `- Findings: ${summary.critical} critical, ${summary.high} high, ${summary.medium} medium, ${summary.low} low, ${summary.info} info`,
  );
  if (meta.partial?.message) lines.push(`- Partial scan: ${oneLine(meta.partial.message)}`);

  lines.push('', '## Security findings', '');
  if (findings.length === 0) lines.push('No issues detected in this pass.');
  findings.forEach((f, i) => {
    lines.push(`### ${i + 1}. [${f.severity.toUpperCase()}] ${esc(f.title)}`, '');
    lines.push(
      `${f.category.replace(/_/g, ' ')}${f.location ? ` · ${esc(f.location)}` : ''}`,
      '',
      f.description,
      '',
    );
    if (f.evidence) lines.push('Evidence:', '', ...fence(f.evidence), '');
    lines.push(`**Fix:** ${f.remediation}`, '');
  });

  if (ai) {
    lines.push('## AI-readiness', '');
    for (const c of ai.checks) {
      lines.push(`- **${esc(c.label)}**: ${c.status.toUpperCase()}. ${esc(c.detail)}`);
    }
    lines.push('');
  }

  if (tls) {
    lines.push('## TLS', '');
    lines.push(`- Version: ${tls.version || 'unknown'}`);
    lines.push(
      `- Post-quantum hybrid key exchange: ${tls.pqHybrid === true ? 'yes' : tls.pqHybrid === false ? 'no' : 'not tested'}`,
    );
    if (tls.cert) lines.push(`- Certificate expires in ${tls.cert.daysUntilExpiry} days`);
    lines.push('');
  }

  // The sample's findings are made up, so a prompt to "fix" them would only mislead.
  if (!options.sample) {
    lines.push(
      '## Fix prompt for your AI coding tool',
      '',
      ...fence(buildAllFixPrompts(report)),
      '',
    );
  }

  if (report.disclaimers.length > 0) {
    lines.push('---', '', ...report.disclaimers.map((d) => `_${oneLine(d)}_`), '');
  }
  return lines.join('\n');
}

/** Save text as a file in the browser. Browser only. */
export function downloadText(filename: string, mime: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: `${mime};charset=utf-8` }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
