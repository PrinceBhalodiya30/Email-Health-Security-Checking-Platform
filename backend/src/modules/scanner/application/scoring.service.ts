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
}

export const CHECK_WEIGHT_TABLE: Record<ScannerCheckType, CheckWeightConfig> = {
  MX: { category: 'DELIVERY', maxScore: 40, warnRatio: 0.6 },
  BLOCKLISTS: { category: 'DELIVERY', maxScore: 35, warnRatio: 0.45 },
  MTA_STS: { category: 'DELIVERY', maxScore: 15, warnRatio: 0.5 },
  TLS_RPT: { category: 'DELIVERY', maxScore: 10, warnRatio: 0.5 },
  DMARC: { category: 'SECURITY', maxScore: 30, warnRatio: 0.5 },
  SPF: { category: 'SECURITY', maxScore: 25, warnRatio: 0.6 },
  DKIM: { category: 'SECURITY', maxScore: 15, warnRatio: 0.5 },
  DNSSEC: { category: 'SECURITY', maxScore: 10, warnRatio: 0.5 },
  CAA: { category: 'SECURITY', maxScore: 5, warnRatio: 0.6 },
  DOMAIN_EXPIRY: { category: 'SECURITY', maxScore: 5, warnRatio: 0.4 },
  FORGOTTEN_SERVICES: { category: 'SECURITY', maxScore: 5, warnRatio: 0.4 },
  LOOKALIKE_DOMAINS: { category: 'SECURITY', maxScore: 5, warnRatio: 0.6 },
};

const CORE_CHECK_TYPES = new Set<ScannerCheckType>(['MX', 'SPF', 'DMARC']);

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

    let deliveryEarned = 0;
    let deliveryMax = 0;
    let securityEarned = 0;
    let securityMax = 0;
    let assessedCoreCount = 0;
    let assessedCount = 0;
    let notAssessedCount = 0;
    let errorCount = 0;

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

        if (weight.category === 'DELIVERY') {
          deliveryEarned += score;
          deliveryMax += weight.maxScore;
        } else {
          securityEarned += score;
          securityMax += weight.maxScore;
        }
      } else if (result.logicalStatus === 'NOT_ASSESSED') {
        const reason = result.errorReason ?? result.explanation;
        notAssessedCount += 1;
        limitations.push(`${result.checkType} was not assessed (${reason})`);
      } else if (result.logicalStatus === 'ERROR') {
        const reason = result.errorReason ?? result.explanation;
        errorCount += 1;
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
      deliveryMax > 0 ? Math.round((deliveryEarned / deliveryMax) * 100) : null;
    const scoreSecurity =
      securityMax > 0 ? Math.round((securityEarned / securityMax) * 100) : null;

    const totalMax = deliveryMax + securityMax;
    const totalEarned = deliveryEarned + securityEarned;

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
      errorCount,
      notAssessedCount,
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
