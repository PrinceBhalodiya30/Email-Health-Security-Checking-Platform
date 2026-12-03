import { ConfigService } from '@nestjs/config';
import {
  DnsLookupError,
  DnsResolver,
} from '../../../infrastructure/dns/dns-resolver.interface';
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
    expect(outcome.scores.finalScanStatus).toBe('COMPLETE');
    expect(outcome.scores.scoreTotal).not.toBeNull();
    expect(persistScanExecution).toHaveBeenCalledTimes(1);
  });

  it('short-circuits NXDOMAIN domains with no score, no grade, and all checks skipped', async () => {
    const mxExec = jest.fn();
    const spfExec = jest.fn();
    const checkers: DomainChecker[] = [
      { checkType: 'MX', execute: mxExec },
      { checkType: 'SPF', execute: spfExec },
    ];

    const dnsResolver = {
      resolveNs: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'not found')),
      resolveA: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'not found')),
    } as unknown as DnsResolver;

    const persistScanExecution = jest.fn().mockResolvedValue(true);
    const repo: ScannerRepositoryPort = { persistScanExecution };

    const orchestrator = new ScanOrchestratorService(
      checkers,
      new ScoringService(),
      new FindingGeneratorService(),
      repo,
      configService,
      dnsResolver,
    );

    const outcome = await orchestrator.runScan({
      scanId: 'scan-nx-1',
      domain: 'nonexistent-test-99999.co.uk',
      domainId: null,
      expectedStartedAt: new Date('2026-12-02T12:00:00Z'),
    });

    expect(mxExec).not.toHaveBeenCalled();
    expect(spfExec).not.toHaveBeenCalled();
    expect(outcome.scores.finalScanStatus).toBe('FAILED');
    expect(outcome.scores.scoreTotal).toBeNull();
    expect(outcome.scores.grade).toBeNull();
    expect(outcome.findingsCount).toBe(0);
    expect(outcome.checksCount).toBe(2);
  });

  it('does NOT trigger NXDOMAIN short-circuit on DNS TIMEOUT or SERVFAIL', async () => {
    const mxPass: CheckerResult = {
      checkType: 'MX',
      category: 'DELIVERY',
      logicalStatus: 'PASS',
      severity: 'LOW',
      observedValue: '10 mx.example.com',
      expectedCondition: 'Valid MX',
      evidence: {},
      source: 'dns-mx',
      observedAt: new Date(),
      explanation: 'Valid MX',
      recommendationCode: null,
      errorReason: null,
      checkerVersion: '1.0.0',
      dnsRecords: [],
    };
    const mxExec = jest.fn().mockResolvedValue(mxPass);
    const checkers: DomainChecker[] = [{ checkType: 'MX', execute: mxExec }];

    for (const code of ['TIMEOUT', 'SERVFAIL'] as const) {
      mxExec.mockClear();
      const dnsResolver = {
        resolveNs: jest
          .fn()
          .mockRejectedValue(new DnsLookupError(code, `DNS ${code}`)),
        resolveA: jest.fn(),
      } as unknown as DnsResolver;

      const orchestrator = new ScanOrchestratorService(
        checkers,
        new ScoringService(),
        new FindingGeneratorService(),
        { persistScanExecution: jest.fn().mockResolvedValue(true) },
        configService,
        dnsResolver,
      );

      const outcome = await orchestrator.runScan({
        scanId: `scan-${code}`,
        domain: 'example.com',
        domainId: null,
        expectedStartedAt: new Date('2026-12-02T12:00:00Z'),
      });

      expect(mxExec).toHaveBeenCalledTimes(1);
      expect(outcome.scores.finalScanStatus).not.toBe('FAILED');
    }
  });

  it('marks Null MX + SPF -all + DMARC p=reject (and empty DKIM p=) as PASS', async () => {
    const base: CheckerResult = {
      checkType: 'MX',
      category: 'DELIVERY',
      logicalStatus: 'WARNING',
      severity: 'MEDIUM',
      observedValue: '0 .',
      expectedCondition: 'Valid MX',
      evidence: { nullMx: true },
      source: 'dns-mx',
      observedAt: new Date(),
      explanation: 'Null MX',
      recommendationCode: null,
      errorReason: null,
      checkerVersion: '1.0.0',
      dnsRecords: [],
    };
    const spfPass: CheckerResult = {
      ...base,
      checkType: 'SPF',
      category: 'SECURITY',
      logicalStatus: 'PASS',
      severity: 'LOW',
      evidence: { allQualifier: '-' },
    };
    const dmarcPass: CheckerResult = {
      ...base,
      checkType: 'DMARC',
      category: 'SECURITY',
      logicalStatus: 'PASS',
      severity: 'LOW',
      evidence: { policy: 'reject' },
    };
    const dkimEmpty: CheckerResult = {
      ...base,
      checkType: 'DKIM',
      category: 'SECURITY',
      logicalStatus: 'WARNING',
      severity: 'MEDIUM',
      recommendationCode: 'ROTATE_DKIM_KEY',
      evidence: { foundSelectors: [{ selector: 'dkim', validKey: false }] },
    };

    const persistScanExecution = jest.fn().mockResolvedValue(true);
    const recordScanCheckCompleted = jest.fn().mockResolvedValue(undefined);
    const orchestrator = new ScanOrchestratorService(
      [
        { checkType: 'MX', execute: jest.fn().mockResolvedValue(base) },
        { checkType: 'SPF', execute: jest.fn().mockResolvedValue(spfPass) },
        { checkType: 'DMARC', execute: jest.fn().mockResolvedValue(dmarcPass) },
        { checkType: 'DKIM', execute: jest.fn().mockResolvedValue(dkimEmpty) },
      ],
      new ScoringService(),
      new FindingGeneratorService(),
      { persistScanExecution },
      configService,
      undefined,
      { recordScanCheckCompleted } as never,
    );

    const outcome = await orchestrator.runScan({
      scanId: 'scan-null-mx',
      domain: 'example.com',
      domainId: null,
      expectedStartedAt: new Date('2026-12-02T12:00:00Z'),
    });

    expect(recordScanCheckCompleted).toHaveBeenCalledTimes(4);
    expect(recordScanCheckCompleted).toHaveBeenCalledWith('scan-null-mx', 'MX');

    expect(outcome.scores.scoreTotal).toBe(100);
    expect(outcome.findingsCount).toBe(0);
    const callArg = (
      persistScanExecution.mock.calls as Array<[{ checks: CheckerResult[] }]>
    )[0][0];
    expect(
      callArg.checks.find((c) => c.checkType === 'MX')?.logicalStatus,
    ).toBe('PASS');
    expect(
      callArg.checks.find((c) => c.checkType === 'DKIM')?.logicalStatus,
    ).toBe('PASS');
  });

  it('collects non-scored domainBasics (NS, A, AAAA) for existing domains', async () => {
    const persistScanExecution = jest.fn().mockResolvedValue(true);
    const dnsResolver = {
      resolveNs: jest
        .fn()
        .mockResolvedValue(['ns1.example.com', 'ns2.example.com']),
      resolveA: jest.fn().mockResolvedValue(['93.184.216.34']),
      resolveAaaa: jest.fn().mockResolvedValue(['2606:2800:220:1::248']),
    };

    const orchestrator = new ScanOrchestratorService(
      [
        {
          checkType: 'MX',
          execute: jest.fn().mockResolvedValue({
            checkType: 'MX',
            category: 'DELIVERY',
            logicalStatus: 'PASS',
            severity: 'LOW',
            observedValue: '10 mail.example.com',
            expectedCondition: 'Valid MX',
            evidence: {},
            source: 'dns-mx',
            observedAt: new Date(),
            explanation: 'MX valid',
            recommendationCode: null,
            errorReason: null,
            checkerVersion: '1.0.0',
            dnsRecords: [],
          }),
        },
      ],
      new ScoringService(),
      new FindingGeneratorService(),
      { persistScanExecution },
      configService,
      dnsResolver as never,
    );

    await orchestrator.runScan({
      scanId: 'scan-basics',
      domain: 'example.com',
      domainId: null,
      expectedStartedAt: new Date('2026-12-03T10:00:00Z'),
    });

    const callArg = (
      persistScanExecution.mock.calls as Array<
        [
          {
            domainBasics?: {
              nameservers: string[];
              ipv4: string[];
              ipv6: string[];
            };
          },
        ]
      >
    )[0][0];

    expect(callArg.domainBasics).toEqual({
      nameservers: ['ns1.example.com', 'ns2.example.com'],
      ipv4: ['93.184.216.34'],
      ipv6: ['2606:2800:220:1::248'],
    });
  });
});
