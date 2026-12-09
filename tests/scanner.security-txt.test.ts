import { describe, expect, it } from 'vitest';
import { evaluateSecurityTxt } from '../lib/scanner/rules/securityTxt';

const U = 'https://app.test/.well-known/security.txt';
describe('evaluateSecurityTxt', () => {
  it('reports a real security.txt as info', () => {
    const f = evaluateSecurityTxt(
      200,
      'Contact: https://app.test/report\nExpires: 2027-01-01T00:00:00Z\n',
      U,
      'text/plain',
    );
    expect(f).toMatchObject({ severity: 'info', ruleId: 'info.security_txt_present' });
    expect(f?.evidence).toContain('Expires');
  });
  it('notes a missing Expires', () => {
    expect(
      evaluateSecurityTxt(200, 'Contact: https://app.test/report', U, null)?.remediation,
    ).toMatch(/Expires/);
  });
  it('ignores 404, html fallbacks and files without Contact', () => {
    expect(evaluateSecurityTxt(404, 'Contact: x', U, 'text/plain')).toBeNull();
    expect(
      evaluateSecurityTxt(200, '<html>Contact: x</html>', U, 'text/html; charset=utf-8'),
    ).toBeNull();
    expect(evaluateSecurityTxt(200, 'hello', U, 'text/plain')).toBeNull();
  });
});
