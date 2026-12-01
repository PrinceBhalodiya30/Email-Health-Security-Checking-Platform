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
});
