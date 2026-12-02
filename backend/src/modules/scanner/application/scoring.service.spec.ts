import { CheckerResult, ScannerCheckType } from '../domain/scanner.types';
import { gradeForScore, ScoringService } from './scoring.service';

function makeResult(
  checkType: ScannerCheckType,
  logicalStatus: CheckerResult['logicalStatus'],
): CheckerResult {
  return {
    checkType,
    category:
      checkType === 'MX' ||
      checkType === 'BLOCKLISTS' ||
      checkType === 'MTA_STS' ||
      checkType === 'TLS_RPT'
        ? 'DELIVERY'
        : 'SECURITY',
    logicalStatus,
    severity: 'LOW',
    observedValue: 'test',
    expectedCondition: 'test',
    evidence: {},
    source: 'test',
    observedAt: new Date('2026-11-30T12:00:00Z'),
    explanation: 'test',
    recommendationCode: null,
    errorReason:
      logicalStatus === 'NOT_ASSESSED' || logicalStatus === 'ERROR'
        ? 'unavailable'
        : null,
    checkerVersion: '1.0.0',
    dnsRecords: [],
  };
}

describe('ScoringService', () => {
  const service = new ScoringService();

  it('produces identical deterministic scores for identical inputs and version', () => {
    const inputs = [
      makeResult('MX', 'PASS'),
      makeResult('SPF', 'PASS'),
      makeResult('DMARC', 'PASS'),
      makeResult('DKIM', 'NOT_ASSESSED'),
      makeResult('DNSSEC', 'NOT_ASSESSED'),
    ];

    const first = service.calculate(
      inputs,
      'v1.0.0',
      new Date('2026-11-30T12:00:00Z'),
    );
    const second = service.calculate(
      inputs,
      'v1.0.0',
      new Date('2026-11-30T12:00:00Z'),
    );

    expect(first).toEqual(second);
    expect(first.scoreTotal).toBe(100);
    expect(first.grade).toBe('A');
    expect(first.finalScanStatus).toBe('PARTIAL');
  });

  it('does not penalise NOT_ASSESSED or ERROR checks as failures', () => {
    const withPassOnly = service.calculate(
      [
        makeResult('MX', 'PASS'),
        makeResult('SPF', 'PASS'),
        makeResult('DMARC', 'PASS'),
      ],
      'v1.0.0',
    );

    const withUnassessedAndErrors = service.calculate(
      [
        makeResult('MX', 'PASS'),
        makeResult('SPF', 'PASS'),
        makeResult('DMARC', 'PASS'),
        makeResult('DKIM', 'NOT_ASSESSED'),
        makeResult('BLOCKLISTS', 'NOT_ASSESSED'),
        makeResult('DOMAIN_EXPIRY', 'ERROR'),
      ],
      'v1.0.0',
    );

    expect(withUnassessedAndErrors.scoreTotal).toBe(withPassOnly.scoreTotal);
    expect(withUnassessedAndErrors.scoreDelivery).toBe(100);
    expect(withUnassessedAndErrors.scoreSecurity).toBe(100);
    expect(withUnassessedAndErrors.limitations).toHaveLength(3);
  });

  it('returns null total score when fewer than 2 core checks are assessed', () => {
    const report = service.calculate(
      [
        makeResult('MX', 'PASS'),
        makeResult('SPF', 'ERROR'),
        makeResult('DMARC', 'ERROR'),
      ],
      'v1.0.0',
    );

    expect(report.scoreTotal).toBeNull();
    expect(report.grade).toBeNull();
    expect(report.finalScanStatus).toBe('PARTIAL');
  });

  it('returns FAILED when zero checks were assessed', () => {
    const report = service.calculate(
      [makeResult('MX', 'ERROR'), makeResult('SPF', 'NOT_ASSESSED')],
      'v1.0.0',
    );

    expect(report.scoreTotal).toBeNull();
    expect(report.finalScanStatus).toBe('FAILED');
  });

  it('matches PostgreSQL grade_for_score cutoffs', () => {
    expect(gradeForScore(null)).toBeNull();
    expect(gradeForScore(95)).toBe('A');
    expect(gradeForScore(85)).toBe('B');
    expect(gradeForScore(75)).toBe('C');
    expect(gradeForScore(65)).toBe('D');
    expect(gradeForScore(55)).toBe('E');
    expect(gradeForScore(40)).toBe('F');
  });

  it('computes assessmentCoveragePercent accurately', () => {
    const report = service.calculate(
      [
        makeResult('MX', 'PASS'),
        makeResult('SPF', 'PASS'),
        makeResult('DMARC', 'PASS'),
        makeResult('DKIM', 'NOT_ASSESSED'),
      ],
      'v1.0.0',
    );

    expect(report.assessedCount).toBe(3);
    expect(report.totalChecksCount).toBe(4);
    expect(report.assessmentCoveragePercent).toBe(75);
  });

  it('does not penalise INFO checks or emit spurious error limitations', () => {
    const report = service.calculate(
      [
        makeResult('MX', 'PASS'),
        makeResult('SPF', 'PASS'),
        makeResult('DMARC', 'PASS'),
        makeResult('LOOKALIKE_DOMAINS', 'INFO'),
      ],
      'v1.0.0',
    );

    expect(report.scoreTotal).toBe(100);
    expect(report.scoreSecurity).toBe(100);
    expect(report.scoreDelivery).toBe(100);
    expect(report.limitations).toHaveLength(0);
    expect(report.assessmentCoveragePercent).toBe(75);
  });

  it('counts SPF, DKIM, and DMARC toward both Delivery and Security without double-counting total', () => {
    const report = service.calculate(
      [
        makeResult('MX', 'PASS'), // Delivery only: 30/30
        makeResult('SPF', 'FAIL'), // Both: 0/25
        makeResult('DKIM', 'PASS'), // Both: 20/20
        makeResult('DMARC', 'PASS'), // Both: 30/30
      ],
      'v1.0.0',
    );

    // Delivery: (30 + 0 + 20 + 30) / (30 + 25 + 20 + 30) = 80 / 105 = 76
    expect(report.scoreDelivery).toBe(76);
    // Security: (0 + 20 + 30) / (25 + 20 + 30) = 50 / 75 = 67
    expect(report.scoreSecurity).toBe(67);
    // Total: (30 + 0 + 20 + 30) / (30 + 25 + 20 + 30) = 80 / 105 = 76
    expect(report.scoreTotal).toBe(76);
  });

  it('keeps scan COMPLETE when only DKIM or DOMAIN_EXPIRY could not be assessed', () => {
    const report = service.calculate(
      [
        makeResult('MX', 'PASS'),
        makeResult('SPF', 'PASS'),
        makeResult('DMARC', 'PASS'),
        makeResult('DKIM', 'NOT_ASSESSED'),
        makeResult('DOMAIN_EXPIRY', 'ERROR'),
        makeResult('CAA', 'PASS'),
        makeResult('DNSSEC', 'PASS'),
        makeResult('MTA_STS', 'PASS'),
        makeResult('TLS_RPT', 'PASS'),
        makeResult('BLOCKLISTS', 'PASS'),
        makeResult('FORGOTTEN_SERVICES', 'PASS'),
        makeResult('LOOKALIKE_DOMAINS', 'PASS'),
      ],
      'v1.0.0',
    );

    expect(report.finalScanStatus).toBe('COMPLETE');
    expect(report.scoreTotal).toBe(100);
    expect(report.grade).toBe('A');
  });

  it('keeps no-MX and Null MX scans COMPLETE and marks scoreDelivery null', () => {
    const nullMxResult: CheckerResult = {
      ...makeResult('MX', 'PASS'),
      evidence: { nullMx: true },
    };
    const report = service.calculate(
      [
        nullMxResult,
        makeResult('SPF', 'PASS'),
        makeResult('DMARC', 'PASS'),
        makeResult('DKIM', 'PASS'),
        makeResult('MTA_STS', 'NOT_ASSESSED'),
        makeResult('TLS_RPT', 'NOT_ASSESSED'),
        makeResult('BLOCKLISTS', 'NOT_ASSESSED'),
        makeResult('CAA', 'PASS'),
        makeResult('DNSSEC', 'PASS'),
        makeResult('DOMAIN_EXPIRY', 'PASS'),
        makeResult('FORGOTTEN_SERVICES', 'PASS'),
        makeResult('LOOKALIKE_DOMAINS', 'PASS'),
      ],
      'v1.0.0',
    );

    expect(report.finalScanStatus).toBe('COMPLETE');
    expect(report.scoreDelivery).toBeNull();
    expect(report.scoreTotal).toBe(100);
  });
});
