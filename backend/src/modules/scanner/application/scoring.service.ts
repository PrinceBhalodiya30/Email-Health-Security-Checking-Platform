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
    const mxResult = results.find((r) => r.checkType === 'MX');
    const isNoOrNullMx =
      mxResult !== undefined &&
      (mxResult.logicalStatus === 'FAIL' || mxResult.evidence?.nullMx === true);
    const isIntentionalNoEmailDomain =
      mxResult?.evidence?.intentionalNoEmailDomain === true;
    const allCoreFourErrored = ['MX', 'SPF', 'DKIM', 'DMARC'].every(
      (type) =>
        results.find((r) => r.checkType === type)?.logicalStatus === 'ERROR',
    );

    const {
      perCheckScores,
      limitations,
      deliveryEarned,
      deliveryMax,
      securityEarned,
      securityMax,
      totalEarned,
      totalMax,
      assessedCoreCount,
      assessedCount,
      notAssessedCount,
      errorCount,
      blockingNotAssessedCount,
      blockingErrorCount,
    } = this.evaluateResults(results, isNoOrNullMx);

    const scoreDelivery =
      !allCoreFourErrored && !isIntentionalNoEmailDomain && deliveryMax > 0
        ? Math.round((deliveryEarned / deliveryMax) * 100)
        : null;
    const scoreSecurity =
      !allCoreFourErrored && securityMax > 0
        ? Math.round((securityEarned / securityMax) * 100)
        : null;

    const coreErrored = ['MX', 'SPF', 'DMARC'].filter(
      (type) =>
        results.find((r) => r.checkType === type)?.logicalStatus === 'ERROR',
    );
    const hasCoreError = coreErrored.length > 0;
    const isNxdomain = results.some((r) => r.evidence?.nxdomain === true);

    // Require at least 2 core checks (MX, SPF, DMARC) AND no core check errors to present a reliable grade
    const hasSufficientCoreEvidence =
      assessedCoreCount >= 2 && totalMax > 0 && !hasCoreError;
    const scoreTotal = hasSufficientCoreEvidence
      ? Math.round((totalEarned / totalMax) * 100)
      : null;

    if (assessedCount === 0) {
      limitations.push(
        isNxdomain
          ? "This domain doesn't exist"
          : "We couldn't reach DNS, please try again",
      );
    } else if (hasCoreError) {
      limitations.push(
        `Core check(s) errored (${coreErrored.join(', ')}); overall score and grade are withheld until all core checks complete.`,
      );
    } else if (!hasSufficientCoreEvidence) {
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

  private evaluateResults(results: CheckerResult[], isNoOrNullMx: boolean) {
    const state = {
      perCheckScores: [] as CheckScoreEntry[],
      limitations: [] as string[],
      deliveryEarned: 0,
      deliveryMax: 0,
      securityEarned: 0,
      securityMax: 0,
      totalEarned: 0,
      totalMax: 0,
      assessedCoreCount: 0,
      assessedCount: 0,
      notAssessedCount: 0,
      errorCount: 0,
      blockingNotAssessedCount: 0,
      blockingErrorCount: 0,
    };

    for (const result of results) {
      this.accumulateCheckResult(result, isNoOrNullMx, state);
    }

    return state;
  }

  private accumulateCheckResult(
    result: CheckerResult,
    isNoOrNullMx: boolean,
    state: {
      perCheckScores: CheckScoreEntry[];
      limitations: string[];
      deliveryEarned: number;
      deliveryMax: number;
      securityEarned: number;
      securityMax: number;
      totalEarned: number;
      totalMax: number;
      assessedCoreCount: number;
      assessedCount: number;
      notAssessedCount: number;
      errorCount: number;
      blockingNotAssessedCount: number;
      blockingErrorCount: number;
    },
  ): void {
    const weight = CHECK_WEIGHT_TABLE[result.checkType];
    const included = isAssessedStatus(result.logicalStatus);
    let score: number | null = null;

    if (included) {
      score = this.recordAssessed(result, weight, state);
    } else {
      this.recordUnassessed(result, isNoOrNullMx, state);
    }

    state.perCheckScores.push({
      checkType: result.checkType,
      category: weight.category,
      dbStatus: mapLogicalStatusToDb(result.logicalStatus),
      score,
      maxScore: weight.maxScore,
      includedInScore: included,
    });
  }

  private recordAssessed(
    result: CheckerResult,
    weight: CheckWeightConfig,
    state: {
      deliveryEarned: number;
      deliveryMax: number;
      securityEarned: number;
      securityMax: number;
      totalEarned: number;
      totalMax: number;
      assessedCoreCount: number;
      assessedCount: number;
    },
  ): number {
    state.assessedCount += 1;
    if (CORE_CHECK_TYPES.has(result.checkType)) {
      state.assessedCoreCount += 1;
    }
    const score = computeAssessedScore(
      result.logicalStatus as 'PASS' | 'WARNING' | 'FAIL',
      weight.maxScore,
      weight.warnRatio,
    );
    state.totalEarned += score;
    state.totalMax += weight.maxScore;
    if (weight.countsTowardDelivery ?? weight.category === 'DELIVERY') {
      state.deliveryEarned += score;
      state.deliveryMax += weight.maxScore;
    }
    if (weight.countsTowardSecurity ?? weight.category === 'SECURITY') {
      state.securityEarned += score;
      state.securityMax += weight.maxScore;
    }
    return score;
  }

  private recordUnassessed(
    result: CheckerResult,
    isNoOrNullMx: boolean,
    state: {
      limitations: string[];
      notAssessedCount: number;
      errorCount: number;
      blockingNotAssessedCount: number;
      blockingErrorCount: number;
    },
  ): void {
    const reason = result.errorReason ?? result.explanation;
    if (result.logicalStatus === 'NOT_ASSESSED') {
      state.notAssessedCount += 1;
      if (this.isBlockingNotAssessed(result.checkType, isNoOrNullMx)) {
        state.blockingNotAssessedCount += 1;
      }
      state.limitations.push(
        `${result.checkType} was not assessed (${reason})`,
      );
      return;
    }
    if (result.logicalStatus === 'ERROR') {
      state.errorCount += 1;
      if (!NON_BLOCKING_PARTIAL_CHECKS.has(result.checkType)) {
        state.blockingErrorCount += 1;
      }
      state.limitations.push(
        `${result.checkType} encountered a technical error (${reason})`,
      );
    }
  }

  private isBlockingNotAssessed(
    checkType: ScannerCheckType,
    isNoOrNullMx: boolean,
  ): boolean {
    if (NON_BLOCKING_PARTIAL_CHECKS.has(checkType)) {
      return false;
    }
    return !(isNoOrNullMx && MX_DEPENDENT_CHECKS.has(checkType));
  }
}
