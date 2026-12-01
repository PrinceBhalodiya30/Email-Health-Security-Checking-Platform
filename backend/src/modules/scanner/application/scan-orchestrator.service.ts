import { Inject, Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DOMAIN_CHECKER_VERSION } from '../infrastructure/checkers/checker.constants';
import { DomainChecker, SCANNER_CHECKERS } from '../domain/checker.interface';
import {
  CheckerContext,
  CheckerResult,
  NormalizedScoreReport,
} from '../domain/scanner.types';
import {
  SCANNER_REPOSITORY,
  ScannerRepositoryPort,
} from '../domain/scanner-repository.port';
import { FindingGeneratorService } from './finding-generator.service';
import { ScoringService } from './scoring.service';

export interface RunScanCommand {
  scanId: string;
  domain: string;
  domainId: string | null;
  expectedStartedAt: Date;
}

export interface RunScanOutcome {
  committed: boolean;
  scores: NormalizedScoreReport;
  checksCount: number;
  findingsCount: number;
}

@Injectable()
export class ScanOrchestratorService {
  private readonly logger = new Logger(ScanOrchestratorService.name);

  constructor(
    @Inject(SCANNER_CHECKERS)
    private readonly checkers: DomainChecker[],
    private readonly scoringService: ScoringService,
    private readonly findingGenerator: FindingGeneratorService,
    @Inject(SCANNER_REPOSITORY)
    private readonly scannerRepository: ScannerRepositoryPort,
    private readonly configService: ConfigService,
  ) {}

  async runScan(command: RunScanCommand): Promise<RunScanOutcome> {
    const rulesVersion = this.configService.get<string>(
      'SCANNER_RULES_VERSION',
      'v1.0.0',
    );
    const concurrency = this.configService.get<number>(
      'SCANNER_CONCURRENCY',
      4,
    );

    const context: CheckerContext = {
      scanId: command.scanId,
      domain: command.domain,
      rulesVersion,
    };

    const results = await this.executeWithConcurrency(
      this.checkers,
      concurrency,
      async (checker) => this.runCheckerSafely(checker, context),
    );

    const findings = this.findingGenerator.generate(results);
    const scores = this.scoringService.calculate(results, rulesVersion);
    const detectedProviders = this.extractDetectedProviders(results);

    const committed = await this.scannerRepository.persistScanExecution({
      scanId: command.scanId,
      domainId: command.domainId,
      expectedStartedAt: command.expectedStartedAt,
      checks: results,
      findings,
      scores,
      detectedProviders,
    });

    if (!committed) {
      this.logger.warn(
        `Scan persistence fenced out (stale worker lease) scanId=${command.scanId}`,
      );
    }

    return {
      committed,
      scores,
      checksCount: results.length,
      findingsCount: findings.length,
    };
  }

  private async runCheckerSafely(
    checker: DomainChecker,
    context: CheckerContext,
  ): Promise<CheckerResult> {
    try {
      return await checker.execute(context);
    } catch (error) {
      const reason =
        error instanceof Error ? error.message : 'Unexpected checker error';
      this.logger.warn(
        `Checker ${checker.checkType} failed for domain=${context.domain}: ${reason}`,
      );
      return {
        checkType: checker.checkType,
        category:
          checker.checkType === 'MX' ||
          checker.checkType === 'BLOCKLISTS' ||
          checker.checkType === 'MTA_STS' ||
          checker.checkType === 'TLS_RPT'
            ? 'DELIVERY'
            : 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          'Checker execution completes without technical error',
        evidence: { error: reason },
        source: 'scanner-orchestrator',
        observedAt: new Date(),
        explanation: `${checker.checkType} check could not complete due to a technical error.`,
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }
  }

  private async executeWithConcurrency<TItem, TResult>(
    items: TItem[],
    concurrency: number,
    workerFn: (item: TItem) => Promise<TResult>,
  ): Promise<TResult[]> {
    const results: TResult[] = new Array<TResult>(items.length);
    let nextIndex = 0;

    const runNext = async (): Promise<void> => {
      if (nextIndex >= items.length) {
        return;
      }
      const currentIndex = nextIndex;
      nextIndex += 1;
      results[currentIndex] = await workerFn(items[currentIndex]);
      await runNext();
    };

    const runners = Array.from(
      { length: Math.min(concurrency, Math.max(1, items.length)) },
      () => runNext(),
    );

    await Promise.all(runners);
    return results;
  }

  private extractDetectedProviders(
    results: CheckerResult[],
  ): Record<string, string | string[] | boolean | number | null> {
    const providers: Record<
      string,
      string | string[] | boolean | number | null
    > = {};
    for (const r of results) {
      if (
        r.checkType === 'MX' &&
        typeof r.evidence.detectedMailProvider === 'string'
      ) {
        providers.mail = r.evidence.detectedMailProvider;
      }
      if (r.checkType === 'SPF' && Array.isArray(r.evidence.detectedSenders)) {
        providers.spfSenders = r.evidence.detectedSenders.filter(
          (s): s is string => typeof s === 'string',
        );
      }
    }
    return providers;
  }
}
