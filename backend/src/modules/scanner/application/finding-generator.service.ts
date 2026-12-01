import { Injectable } from '@nestjs/common';
import { CheckerResult, GeneratedFinding } from '../domain/scanner.types';

@Injectable()
export class FindingGeneratorService {
  generate(results: CheckerResult[]): GeneratedFinding[] {
    const findings: GeneratedFinding[] = [];

    for (const result of results) {
      // Never generate security/delivery findings from NOT_ASSESSED or ERROR
      if (
        result.logicalStatus !== 'FAIL' &&
        result.logicalStatus !== 'WARNING'
      ) {
        continue;
      }

      findings.push({
        checkType: result.checkType,
        severity: result.severity,
        title: this.buildTitle(result),
        detail: result.explanation,
        evidence: {
          observedValue: result.observedValue,
          expectedCondition: result.expectedCondition,
          source: result.source,
          observedAt: result.observedAt.toISOString(),
          recommendationCode: result.recommendationCode,
          ...result.evidence,
        },
      });
    }

    return findings;
  }

  private buildTitle(result: CheckerResult): string {
    const prefix =
      result.logicalStatus === 'FAIL' ? 'Issue detected' : 'Improvement needed';
    return `${result.checkType}: ${prefix}`;
  }
}
