import { ConfigService } from '@nestjs/config';
import { DomainChecker } from '../domain/checker.interface';
import { ScannerRepositoryPort } from '../domain/scanner-repository.port';
import { CheckerResult } from '../domain/scanner.types';
import { FindingGeneratorService } from './finding-generator.service';
import { ScanOrchestratorService } from './scan-orchestrator.service';
import { ScoringService } from './scoring.service';

describe('ScanOrchestratorService', () => {
  const configService = {
    get: jest.fn((_k: string, fallback?: unknown) => fallback),
  } as unknown as ConfigService;

  it('executes checkers with bounded concurrency, isolates failures, and persists atomically', async () => {
    const mxPass: CheckerResult = {
      checkType: 'MX',
      category: 'DELIVERY',
      logicalStatus: 'PASS',
      severity: 'LOW',
      observedValue: '10 mx.example.com',
      expectedCondition: 'Valid MX',
      evidence: { detectedMailProvider: 'Google Workspace' },
      source: 'dns-mx',
      observedAt: new Date(),
      explanation: 'Valid MX',
      recommendationCode: null,
      errorReason: null,
      checkerVersion: '1.0.0',
      dnsRecords: [],
    };
    const spfFail: CheckerResult = {
      ...mxPass,
      checkType: 'SPF',
      category: 'SECURITY',
      logicalStatus: 'FAIL',
      severity: 'HIGH',
      explanation: 'Missing SPF',
    };
    const dmarcPass: CheckerResult = {
      ...mxPass,
      checkType: 'DMARC',
      category: 'SECURITY',
      logicalStatus: 'PASS',
    };

    const checkers: DomainChecker[] = [
      { checkType: 'MX', execute: jest.fn().mockResolvedValue(mxPass) },
      { checkType: 'SPF', execute: jest.fn().mockResolvedValue(spfFail) },
      { checkType: 'DMARC', execute: jest.fn().mockResolvedValue(dmarcPass) },
      {
        checkType: 'DOMAIN_EXPIRY',
        execute: jest.fn().mockRejectedValue(new Error('RDAP crashed')),
      },
    ];

    const persistScanExecution = jest.fn().mockResolvedValue(true);
    const repo: ScannerRepositoryPort = { persistScanExecution };

    const orchestrator = new ScanOrchestratorService(
      checkers,
      new ScoringService(),
      new FindingGeneratorService(),
      repo,
      configService,
    );

    const outcome = await orchestrator.runScan({
      scanId: 'scan-100',
      domain: 'example.com',
      domainId: null,
      expectedStartedAt: new Date('2026-11-30T12:00:00Z'),
    });

    expect(outcome.committed).toBe(true);
    expect(outcome.checksCount).toBe(4);
    expect(outcome.findingsCount).toBe(1);
    expect(outcome.scores.finalScanStatus).toBe('PARTIAL');
    expect(outcome.scores.scoreTotal).not.toBeNull();
    expect(persistScanExecution).toHaveBeenCalledTimes(1);
  });
});
