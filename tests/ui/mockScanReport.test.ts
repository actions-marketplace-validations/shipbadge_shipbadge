import { describe, expect, it } from 'vitest';
import { buildMockScanReport } from '@/lib/ui/mockScanReport';

describe('buildMockScanReport', () => {
  it('includes a TLS summary with PQ hybrid "unknown" for https targets', () => {
    const report = buildMockScanReport('https://example.com/');

    expect(report.tls).toMatchObject({
      host: 'example.com',
      port: 443,
      version: 'TLSv1.3',
      pqHybrid: 'unknown',
      cert: { keyType: 'EC', keyBits: 256, maxLifetimeDays: 200, autoRenewSignal: true },
    });
    const tlsFindings = report.findings.filter((f) => f.category === 'tls');
    expect(tlsFindings).toHaveLength(1);
    expect(tlsFindings[0]).toMatchObject({
      severity: 'info',
      title: 'Post-quantum key exchange support not tested',
    });
    expect(report.summary.info).toBe(2);
  });

  it('uses an explicit https port', () => {
    expect(buildMockScanReport('https://example.com:8443/').tls?.port).toBe(8443);
  });

  it('omits TLS for plain http targets', () => {
    const report = buildMockScanReport('http://example.com/');
    expect(report.tls).toBeUndefined();
    expect(report.findings.some((f) => f.category === 'tls')).toBe(false);
    expect(report.summary.info).toBe(1);
  });
});
