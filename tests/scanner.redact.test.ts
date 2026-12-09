import { describe, it, expect } from 'vitest';
import { redactSecret, sanitizeEvidenceText } from '../lib/scanner/redact';
import { scanTextForSecrets } from '../lib/scanner/rules/secrets';

describe('scanner redaction', () => {
  it('redacts middle of long secrets', () => {
    const r = redactSecret('sk_live_abcdefghijklmnopqrstuvwxyz');
    expect(r).not.toContain('abcdefghijklmnopqrstuvwxyz');
    expect(r).toMatch(/^sk_l…/);
  });

  it('does not echo full Stripe key in evidence', () => {
    const key = 'sk_live_' + 'a'.repeat(32);
    const body = `const x = "${key}";`;
    const findings = scanTextForSecrets(body, 'https://app.test/bundle.js');
    expect(findings.length).toBeGreaterThan(0);
    expect(JSON.stringify(findings)).not.toContain(key);
    expect(findings[0].evidence).toContain('Redacted preview');
  });

  it('sanitizes assignment patterns in evidence snippets', () => {
    const text = 'api_key=supersecretvalue1234567890';
    const out = sanitizeEvidenceText(text);
    expect(out).not.toContain('supersecretvalue1234567890');
  });
});
