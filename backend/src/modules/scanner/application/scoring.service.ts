import { Injectable } from '@nestjs/common';
import {
  CheckerResult,
  CheckScoreEntry,
  LogicalCheckStatus,
  mapLogicalStatusToDb,
  NormalizedScoreReport,
  ScannerCheckCategory,
  ScannerCheckType,
  ScanGrade,
} from '../domain/scanner.types';

interface CheckWeightConfig {
  category: ScannerCheckCategory;
  maxScore: number;
  warnRatio: number;
  countsTowardDelivery?: boolean;
  countsTowardSecurity?: boolean;
}

export const CHECK_WEIGHT_TABLE: Record<ScannerCheckType, CheckWeightConfig> = {
  MX: {
    category: 'DELIVERY',
    maxScore: 30,
    warnRatio: 0.6,
    countsTowardDelivery: true,
    countsTowardSecurity: false,
  },
  BLOCKLISTS: {
    category: 'DELIVERY',
    maxScore: 10,
    warnRatio: 0.5,
    countsTowardDelivery: true,
    countsTowardSecurity: false,
  },
  MTA_STS: {
    category: 'DELIVERY',
    maxScore: 5,
    warnRatio: 0.5,
    countsTowardDelivery: true,
    countsTowardSecurity: false,
  },
  TLS_RPT: {
    category: 'DELIVERY',
    maxScore: 3,
    warnRatio: 0.5,
    countsTowardDelivery: true,
    countsTowardSecurity: false,
  },
  DMARC: {
    category: 'SECURITY',
    maxScore: 30,
    warnRatio: 0.5,
    countsTowardDelivery: true,
    countsTowardSecurity: true,
  },
  SPF: {
    category: 'SECURITY',
    maxScore: 25,
    warnRatio: 0.6,
    countsTowardDelivery: true,
    countsTowardSecurity: true,
  },
  DKIM: {
    category: 'SECURITY',
    maxScore: 20,
    warnRatio: 0.5,
    countsTowardDelivery: true,
    countsTowardSecurity: true,
  },
  DNSSEC: {
    category: 'SECURITY',
    maxScore: 3,
    warnRatio: 0.5,
    countsTowardDelivery: false,
    countsTowardSecurity: true,
  },
  CAA: {
    category: 'SECURITY',
    maxScore: 2,
    warnRatio: 0.6,
    countsTowardDelivery: false,
    countsTowardSecurity: true,
  },
  DOMAIN_EXPIRY: {
    category: 'SECURITY',
    maxScore: 5,
    warnRatio: 0.4,
    countsTowardDelivery: false,
    countsTowardSecurity: true,
  },
  FORGOTTEN_SERVICES: {
    category: 'SECURITY',
    maxScore: 5,
    warnRatio: 0.4,
    countsTowardDelivery: false,
    countsTowardSecurity: true,
  },
  LOOKALIKE_DOMAINS: {
    category: 'SECURITY',
    maxScore: 5,
    warnRatio: 0.6,
    countsTowardDelivery: false,
    countsTowardSecurity: true,
  },
};

const CORE_CHECK_TYPES = new Set<ScannerCheckType>(['MX', 'SPF', 'DMARC']);
const NON_BLOCKING_PARTIAL_CHECKS = new Set<ScannerCheckType>([
  'DKIM',
  'DOMAIN_EXPIRY',
]);
const MX_DEPENDENT_CHECKS = new Set<ScannerCheckType>([
  'MTA_STS',
  'TLS_RPT',
  'BLOCKLISTS',
]);

/**
 * Mirrors PostgreSQL function grade_for_score(p_score INTEGER).
 */
export function gradeForScore(score: number | null): ScanGrade | null {
  if (score === null) {
    return null;
  }
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  if (score >= 50) return 'E';
  return 'F';
}

function isAssessedStatus(status: LogicalCheckStatus): boolean {
  return status === 'PASS' || status === 'WARNING' || status === 'FAIL';
}

function computeAssessedScore(
  logicalStatus: 'PASS' | 'WARNING' | 'FAIL',
  maxScore: number,
  warnRatio: number,
): number {
  if (logicalStatus === 'PASS') return maxScore;
  if (logicalStatus === 'WARNING') return Math.round(maxScore * warnRatio);
  return 0;
}

function resolveFinalScanStatus(
  assessedCount: number,
  errorCount: number,
  notAssessedCount: number,
  hasSufficientCoreEvidence: boolean,
  scoreTotal: number | null,
): 'COMPLETE' | 'PARTIAL' | 'FAILED' {
  if (assessedCount === 0) {
    return 'FAILED';
  }
  if (
    errorCount > 0 ||
    notAssessedCount > 0 ||
    !hasSufficientCoreEvidence ||
    scoreTotal === null
  ) {
    return 'PARTIAL';
  }
  return 'COMPLETE';
}

@Injectable()
export class ScoringService {
  calculate(
    results: CheckerResult[],
    rulesVersion: string,
    now: Date = new Date(),
  ): NormalizedScoreReport {
    const perCheckScores: CheckScoreEntry[] = [];
    const limitations: string[] = [];

    const mxResult = results.find((r) => r.checkType === 'MX');
    const isNoOrNullMx =
      mxResult !== undefined &&
      (mxResult.logicalStatus === 'FAIL' || mxResult.evidence?.nullMx === true);

    let deliveryEarned = 0;
    let deliveryMax = 0;
    let securityEarned = 0;
    let securityMax = 0;
    let totalEarned = 0;
    let totalMax = 0;
    let assessedCoreCount = 0;
    let assessedCount = 0;
    let notAssessedCount = 0;
    let errorCount = 0;
    let blockingNotAssessedCount = 0;
    let blockingErrorCount = 0;

    for (const result of results) {
      const weight = CHECK_WEIGHT_TABLE[result.checkType];
      const dbStatus = mapLogicalStatusToDb(result.logicalStatus);
      const included = isAssessedStatus(result.logicalStatus);

      let score: number | null = null;
      if (included) {
        assessedCount += 1;
        if (CORE_CHECK_TYPES.has(result.checkType)) {
          assessedCoreCount += 1;
        }
        score = computeAssessedScore(
          result.logicalStatus as 'PASS' | 'WARNING' | 'FAIL',
          weight.maxScore,
          weight.warnRatio,
        );

        totalEarned += score;
        totalMax += weight.maxScore;

        if (weight.countsTowardDelivery ?? weight.category === 'DELIVERY') {
          deliveryEarned += score;
          deliveryMax += weight.maxScore;
        }
        if (weight.countsTowardSecurity ?? weight.category === 'SECURITY') {
          securityEarned += score;
          securityMax += weight.maxScore;
        }
      } else if (result.logicalStatus === 'NOT_ASSESSED') {
        const reason = result.errorReason ?? result.explanation;
        notAssessedCount += 1;
        const skippedForNoMx =
          isNoOrNullMx && MX_DEPENDENT_CHECKS.has(result.checkType);
        if (
          !NON_BLOCKING_PARTIAL_CHECKS.has(result.checkType) &&
          !skippedForNoMx
        ) {
          blockingNotAssessedCount += 1;
        }
        limitations.push(`${result.checkType} was not assessed (${reason})`);
      } else if (result.logicalStatus === 'ERROR') {
        const reason = result.errorReason ?? result.explanation;
        errorCount += 1;
        if (!NON_BLOCKING_PARTIAL_CHECKS.has(result.checkType)) {
          blockingErrorCount += 1;
        }
        limitations.push(
          `${result.checkType} encountered a technical error (${reason})`,
        );
      }

      perCheckScores.push({
        checkType: result.checkType,
        category: weight.category,
        dbStatus,
        score,
        maxScore: weight.maxScore,
        includedInScore: included,
      });
    }

    const scoreDelivery =
      !isNoOrNullMx && deliveryMax > 0
        ? Math.round((deliveryEarned / deliveryMax) * 100)
        : null;
    const scoreSecurity =
      securityMax > 0 ? Math.round((securityEarned / securityMax) * 100) : null;

    // Require at least 2 core checks (MX, SPF, DMARC) to present a total score
    const hasSufficientCoreEvidence = assessedCoreCount >= 2 && totalMax > 0;
    const scoreTotal = hasSufficientCoreEvidence
      ? Math.round((totalEarned / totalMax) * 100)
      : null;

    if (!hasSufficientCoreEvidence) {
      limitations.push(
        'Insufficient core DNS checks completed (MX, SPF, DMARC) to compute a reliable overall score.',
      );
    }

    const finalScanStatus = resolveFinalScanStatus(
      assessedCount,
      blockingErrorCount,
      blockingNotAssessedCount,
      hasSufficientCoreEvidence,
      scoreTotal,
    );

    const assessmentCoveragePercent =
      results.length > 0
        ? Math.round((assessedCount / results.length) * 100)
        : 0;

    return {
      rulesVersion,
      calculatedAt: now,
      scoreTotal,
      scoreDelivery,
      scoreSecurity,
      grade: gradeForScore(scoreTotal),
      finalScanStatus,
      assessedCount,
      totalChecksCount: results.length,
      assessmentCoveragePercent,
      notAssessedCount,
      errorCount,
      limitations,
      perCheckScores,
    };
  }
}
