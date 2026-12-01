import { ForbiddenException } from '@nestjs/common';
import { Queue } from 'bullmq';
import { RunMonitoringDomainPayload } from '../../../infrastructure/queue/queue.types';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import { DomainVerificationService } from '../../domains/application/domain-verification.service';
import { NotificationsService } from '../../notifications/application/notifications.service';
import { ScanOrchestratorService } from '../../scanner/application/scan-orchestrator.service';
import { CheckerResult } from '../../scanner/domain/scanner.types';
import { MonitoringChangeDetectorService } from './monitoring-change-detector.service';
import { MonitoringService } from './monitoring.service';

function makeCheckerResult(
  checkType: CheckerResult['checkType'],
  logicalStatus: CheckerResult['logicalStatus'],
  observedValue: string | null,
): CheckerResult {
  return {
    checkType,
    category: 'SECURITY',
    logicalStatus,
    severity: 'LOW',
    observedValue,
    expectedCondition: 'test',
    evidence: {},
    source: 'test',
    observedAt: new Date(),
    explanation: 'test',
    recommendationCode: null,
    errorReason: null,
    checkerVersion: '1.0.0',
    dnsRecords: [],
  };
}

describe('Phase 10 Monitoring', () => {
  describe('MonitoringChangeDetectorService', () => {
    const detector = new MonitoringChangeDetectorService();

    it('ignores insignificant MX order and whitespace/case differences', () => {
      const prev = {
        MX: {
          status: 'PASS',
          normalizedValue: '10 mx1.example.com, 20 mx2.example.com',
        },
        SPF: {
          status: 'PASS',
          normalizedValue: 'v=spf1 include:_spf.google.com -all',
        },
      };

      const changes = detector.detectChanges(
        [
          makeCheckerResult(
            'MX',
            'PASS',
            '20 MX2.EXAMPLE.COM, 10   mx1.example.com',
          ),
          makeCheckerResult(
            'SPF',
            'PASS',
            'V=SPF1   include:_spf.google.com   -all',
          ),
        ],
        prev,
      );

      expect(changes).toHaveLength(0);
    });

    it('does not treat DNS timeout (ERROR) or NOT_ASSESSED as a deleted record', () => {
      const prev = {
        SPF: { status: 'PASS', normalizedValue: 'v=spf1 -all' },
      };

      const changes = detector.detectChanges(
        [makeCheckerResult('SPF', 'ERROR', null)],
        prev,
      );
      expect(changes).toHaveLength(0);

      const snapshot = detector.buildSnapshot(
        [makeCheckerResult('SPF', 'ERROR', null)],
        prev,
      );
      expect(snapshot.SPF.status).toBe('PASS');
    });

    it('detects meaningful DEGRADED and RECOVERED changes', () => {
      const prev = {
        DMARC: { status: 'PASS', normalizedValue: 'v=dmarc1; p=reject' },
        SPF: { status: 'FAIL', normalizedValue: null },
      };

      const changes = detector.detectChanges(
        [
          makeCheckerResult('DMARC', 'WARNING', 'v=DMARC1; p=none'),
          makeCheckerResult('SPF', 'PASS', 'v=spf1 -all'),
        ],
        prev,
      );

      expect(changes).toHaveLength(2);
      expect(changes.find((c) => c.checkType === 'DMARC')?.kind).toBe(
        'DEGRADED',
      );
      expect(changes.find((c) => c.checkType === 'SPF')?.kind).toBe(
        'RECOVERED',
      );
    });
  });

  describe('MonitoringService', () => {
    it('blocks enabling monitoring for unverified domains and skips disabled monitoring runs', async () => {
      const domainVerification = {
        assertDomainVerified: jest
          .fn()
          .mockRejectedValue(new ForbiddenException('Unverified domain')),
      } as unknown as DomainVerificationService;

      const prisma = {
        monitoring_domains: {
          findUnique: jest.fn().mockResolvedValue({
            id: 'mon-1',
            active: false,
          }),
        },
      } as unknown as PrismaService;

      const service = new MonitoringService(
        prisma,
        domainVerification,
        new MonitoringChangeDetectorService(),
        {} as ScanOrchestratorService,
        {} as NotificationsService,
        {} as Queue<RunMonitoringDomainPayload>,
      );

      await expect(
        service.enableMonitoring('org-1', 'dom-1', 'user-1'),
      ).rejects.toThrow(ForbiddenException);

      await expect(service.executeMonitoringRun('mon-1')).resolves.toEqual({
        outcome: 'skipped_inactive_or_unverified',
      });
    });
  });
});
