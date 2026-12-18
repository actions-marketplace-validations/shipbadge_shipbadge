import { describe, expect, it } from 'vitest';
import { ciScanUrl, ciWorkflowStep, yamlSingleQuoted } from '@/lib/ui/ciSnippet';

/** Reads the one `url:` line back the way a YAML parser reads a single-quoted scalar. */
function readUrl(step: string): string {
  const lines = step.split('\n');
  const line = lines.find((l) => l.startsWith('    url: '))!;
  const scalar = line.slice('    url: '.length);
  expect(scalar.startsWith("'") && scalar.endsWith("'")).toBe(true);
  const inner = scalar.slice(1, -1);
  // inside single quotes, a lone quote can never appear: only the doubled pair
  expect(inner.replace(/''/g, '')).not.toContain("'");
  return inner.replace(/''/g, "'");
}

describe('ciScanUrl', () => {
  it('keeps origin and path only', () => {
    expect(ciScanUrl('https://user:pw@Example.com:8443/app/?token=abc#frag')).toBe(
      'https://example.com:8443/app/',
    );
    expect(ciScanUrl('https://example.com')).toBe('https://example.com/');
  });

  it('rejects control characters, separators and other schemes', () => {
    for (const bad of [
      'https://example.com/\nfail-on: none',
      'https://example.com/\r',
      'https://example.com/\t',
      'https://example.com/\u0000',
      'https://example.com/\u0085',
      'https://example.com/\u2028x',
      'https://example.com/\u2029x',
      'javascript:alert(1)',
      'ftp://example.com/',
      'not a url',
      '',
    ]) {
      expect(ciScanUrl(bad)).toBeNull();
    }
  });
});

describe('yamlSingleQuoted', () => {
  it('doubles single quotes and leaves everything else literal', () => {
    expect(yamlSingleQuoted("a'b")).toBe("'a''b'");
    expect(yamlSingleQuoted('a: b # c \\ "d"')).toBe('\'a: b # c \\ "d"\'');
  });
});

describe('ciWorkflowStep', () => {
  it('is the ready step with fail-on high and the scanned site', () => {
    expect(ciWorkflowStep('https://example.com/')).toBe(
      [
        '- name: Shipbadge scan',
        '  uses: shipbadge/shipbadge@v1',
        '  with:',
        "    url: 'https://example.com/'",
        '    fail-on: high',
      ].join('\n'),
    );
  });

  it('drops credentials, query and fragment so no token reaches a repo', () => {
    const step = ciWorkflowStep('https://me:secret@example.com/a?api_key=SECRETVALUE#top')!;
    expect(step).not.toMatch(/secret|SECRETVALUE|api_key|#top/i);
    expect(readUrl(step)).toBe('https://example.com/a');
  });

  it('keeps hostile input in one scalar on one line', () => {
    const hostile = [
      "https://example.com/it's",
      "https://example.com/a'b''c",
      'https://example.com/a: b',
      'https://example.com/# comment',
      'https://example.com/a\\b',
      'https://example.com/"quoted"',
      'https://example.com/%0Anew: line',
      'https://example.com/\u00e9\u4e2d',
      'https://\u00e9xample.com/',
    ];
    for (const raw of hostile) {
      const step = ciWorkflowStep(raw)!;
      expect(step).not.toBeNull();
      // exactly the five fixed lines: nothing the URL held opened a new key
      const lines = step.split('\n');
      expect(lines).toHaveLength(5);
      expect(lines[0]).toBe('- name: Shipbadge scan');
      expect(lines[1]).toBe('  uses: shipbadge/shipbadge@v1');
      expect(lines[2]).toBe('  with:');
      expect(lines[4]).toBe('    fail-on: high');
      expect(readUrl(step)).toBe(ciScanUrl(raw));
      expect(step).not.toMatch(/[\u2028\u2029\r]/);
    }
  });

  it('refuses a host that could carry a workflow expression', () => {
    for (const bad of [
      'https://${{secrets.x}}.evil.com/',
      'https://${{ secrets.x }}.evil.com/',
      'https://a{b}.example.com/',
      'https://a_b.example.com/',
    ]) {
      expect(ciScanUrl(bad), bad).toBeNull();
      expect(ciWorkflowStep(bad), bad).toBeNull();
    }
    expect(ciScanUrl('https://[2001:db8::1]:8443/x')).toBe('https://[2001:db8::1]:8443/x');
    expect(ciScanUrl('https://xn--bcher-kva.example/')).toBe('https://xn--bcher-kva.example/');
    for (const ok of ['https://a.example.com/${{x}}', 'https://a.example.com/%24%7B%7Bx%7D%7D']) {
      const step = ciWorkflowStep(ok);
      expect(step === null || !step.includes('${{')).toBe(true);
    }
  });

  it('is null when the address is unsafe', () => {
    expect(ciWorkflowStep('https://example.com/\nfail-on: none')).toBeNull();
    expect(ciWorkflowStep('nonsense')).toBeNull();
  });
});
