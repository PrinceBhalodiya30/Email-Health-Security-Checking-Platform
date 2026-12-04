import { randomUUID } from 'node:crypto';
import { InjectQueue } from '@nestjs/bullmq';
import {
  Injectable,
  Logger,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Queue } from 'bullmq';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import {
  MONITORING_JOBS,
  MONITORING_QUEUE,
} from '../../../infrastructure/queue/queue.constants';
import { RunMonitoringDomainPayload } from '../../../infrastructure/queue/queue.types';
import { sha256Hex } from '../../auth/domain/auth.types';
import { DomainVerificationService } from '../../domains/application/domain-verification.service';
import { NotificationsService } from '../../notifications/application/notifications.service';
import { ScanOrchestratorService } from '../../scanner/application/scan-orchestrator.service';
import {
  DetectedMonitoringChange,
  MonitoredObservationSnapshot,
  MonitoringChangeDetectorService,
} from './monitoring-change-detector.service';

@Injectable()
export class MonitoringService {
  private readonly logger = new Logger(MonitoringService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly domainVerification: DomainVerificationService,
    private readonly changeDetector: MonitoringChangeDetectorService,
    private readonly scanOrchestrator: ScanOrchestratorService,
    private readonly notificationsService: NotificationsService,
    @InjectQueue(MONITORING_QUEUE)
    private readonly monitoringQueue: Queue<RunMonitoringDomainPayload>,
  ) {}

  async enableMonitoring(
    organisationId: string,
    domainId: string,
    userId: string,
  ) {
    // Enforce DNS TXT ownership verification gate before enabling monitoring
    await this.domainVerification.assertDomainVerified(
      domainId,
      organisationId,
    );

    const domainRow = await this.prisma.domains.findFirst({
      where: {
        id: domainId,
        organisation_id: organisationId,
        deleted_at: null,
      },
    });
    if (!domainRow) {
      throw new NotFoundException('Managed domain not found.');
    }

    const subscriptionId = await this.ensureMonitoringEntitlement(
      organisationId,
      userId,
    );

    const existing = await this.prisma.monitoring_domains.findFirst({
      where: { domain_id: domainRow.id, organisation_id: organisationId },
    });

    const now = new Date();
    const record = existing
      ? await this.prisma.monitoring_domains.update({
          where: { id: existing.id },
          data: {
            active: true,
            next_scan_at: existing.next_scan_at ?? now,
          },
        })
      : await this.prisma.monitoring_domains.create({
          data: {
            organisation_id: organisationId,
            subscription_id: subscriptionId,
            domain_id: domainRow.id,
            name: domainRow.name,
            active: true,
            next_scan_at: now,
          },
        });

    await this.prisma.audit_logs.create({
      data: {
        actor_user_id: userId,
        organisation_id: organisationId,
        action: 'monitoring.enabled',
        entity_type: 'monitoring_domain',
        entity_id: record.id,
        after: { domain: domainRow.name },
      },
    });

    return this.mapMonitoringRecord(record);
  }

  async pauseOrResumeMonitoring(
    organisationId: string,
    domainId: string,
    userId: string,
    active: boolean,
  ) {
    if (active) {
      await this.domainVerification.assertDomainVerified(
        domainId,
        organisationId,
      );
    }

    const existing = await this.prisma.monitoring_domains.findFirst({
      where: { domain_id: domainId, organisation_id: organisationId },
    });
    if (!existing) {
      throw new NotFoundException(
        'Monitoring is not configured for this domain.',
      );
    }

    const updated = await this.prisma.monitoring_domains.update({
      where: { id: existing.id },
      data: {
        active,
        ...(active ? { next_scan_at: new Date() } : {}),
      },
    });

    await this.prisma.audit_logs.create({
      data: {
        actor_user_id: userId,
        organisation_id: organisationId,
        action: active ? 'monitoring.resumed' : 'monitoring.paused',
        entity_type: 'monitoring_domain',
        entity_id: updated.id,
      },
    });

    return this.mapMonitoringRecord(updated);
  }

  async disableMonitoring(
    organisationId: string,
    domainId: string,
    userId: string,
  ) {
    const existing = await this.prisma.monitoring_domains.findFirst({
      where: { domain_id: domainId, organisation_id: organisationId },
    });
    if (!existing) {
      throw new NotFoundException(
        'Monitoring is not configured for this domain.',
      );
    }

    await this.prisma.monitoring_domains.delete({ where: { id: existing.id } });

    await this.prisma.audit_logs.create({
      data: {
        actor_user_id: userId,
        organisation_id: organisationId,
        action: 'monitoring.disabled',
        entity_type: 'monitoring_domain',
        entity_id: existing.id,
      },
    });

    return { disabled: true as const };
  }

  async getMonitoringStatus(organisationId: string, domainId: string) {
    const existing = await this.prisma.monitoring_domains.findFirst({
      where: { domain_id: domainId, organisation_id: organisationId },
    });
    if (!existing) {
      return {
        domainId,
        enabled: false,
        active: false,
      };
    }

    return {
      enabled: true,
      ...this.mapMonitoringRecord(existing),
    };
  }

  async getMonitoringHistory(
    organisationId: string,
    domainId: string,
    { page, limit }: { page: number; limit: number } = { page: 1, limit: 20 },
  ) {
    const existing = await this.prisma.monitoring_domains.findFirst({
      where: { domain_id: domainId, organisation_id: organisationId },
    });
    if (!existing) {
      return { items: [], total: 0, page, limit };
    }

    const where = { monitoring_domain_id: existing.id };
    const [rows, total] = await Promise.all([
      this.prisma.monitoring_history.findMany({
        where,
        orderBy: { created_at: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.monitoring_history.count({ where }),
    ]);

    return {
      items: rows.map((h) => ({
        id: h.id,
        scanId: h.scan_id,
        score: h.score,
        grade: h.grade,
        state: h.state,
        changes: h.changes,
        createdAt: h.created_at.toISOString(),
      })),
      total,
      page,
      limit,
    };
  }

  async enqueueDueMonitoringScans(batchSize = 25): Promise<number> {
    const now = new Date();
    const due = await this.prisma.monitoring_domains.findMany({
      where: {
        active: true,
        OR: [{ next_scan_at: null }, { next_scan_at: { lte: now } }],
        domains_monitoring_domains_domain_id_organisation_idTodomains: {
          deleted_at: null,
          verified_at: { not: null },
        },
      },
      take: batchSize,
      orderBy: { next_scan_at: 'asc' },
    });

    const hourBucket = now.toISOString().slice(0, 13);
    let queued = 0;

    for (const item of due) {
      const idempotencyKey = `monitor-${item.id}-${hourBucket}`;
      try {
        await this.monitoringQueue.add(
          MONITORING_JOBS.RUN_DOMAIN_CHECK,
          {
            monitoringDomainId: item.id,
            domainId: item.domain_id,
            organisationId: item.organisation_id,
            domain: item.name,
            correlationId: randomUUID(),
            idempotencyKey,
            requestedAt: now.toISOString(),
          },
          { jobId: idempotencyKey },
        );
        queued += 1;
      } catch (error) {
        this.logger.warn(
          `Failed to enqueue monitoring check for domain=${item.name}: ${error instanceof Error ? error.message : 'unknown'}`,
        );
      }
    }

    return queued;
  }

  async executeMonitoringRun(
    monitoringDomainId: string,
  ): Promise<{ outcome: string }> {
    const monitor = await this.prisma.monitoring_domains.findUnique({
      where: { id: monitoringDomainId },
      include: {
        domains_monitoring_domains_domain_id_organisation_idTodomains: true,
      },
    });

    const domainRow =
      monitor?.domains_monitoring_domains_domain_id_organisation_idTodomains;
    if (
      !monitor ||
      !monitor.active ||
      !domainRow ||
      domainRow.deleted_at !== null ||
      domainRow.verified_at === null
    ) {
      return { outcome: 'skipped_inactive_or_unverified' };
    }

    const startedAt = new Date();
    const scan = await this.prisma.scans.create({
      data: {
        organisation_id: monitor.organisation_id,
        domain_id: monitor.domain_id,
        normalized_domain: monitor.name,
        source: 'MONITOR',
        status: 'RUNNING',
        started_at: startedAt,
      },
    });

    const scanOutcome = await this.scanOrchestrator.runScan({
      scanId: scan.id,
      domain: monitor.name,
      domainId: monitor.domain_id,
      expectedStartedAt: startedAt,
    });

    if (!scanOutcome.committed) {
      return { outcome: 'fenced_out' };
    }

    const persistedChecks = await this.prisma.scan_checks.findMany({
      where: { scan_id: scan.id },
    });

    const checkerResults = persistedChecks.map((c) => {
      const details = (c.details ?? {}) as Record<string, unknown>;
      return {
        checkType: c.check_type,
        category: c.category,
        logicalStatus: (details.logicalStatus ?? c.status) as
          'PASS' | 'WARNING' | 'FAIL' | 'NOT_ASSESSED' | 'ERROR' | 'INFO',
        observedValue:
          typeof details.observedValue === 'string'
            ? details.observedValue
            : null,
      };
    });

    const previousSnapshot =
      (monitor.last_good_state as MonitoredObservationSnapshot | null) ?? null;
    const changes = this.changeDetector.detectChanges(
      checkerResults as Parameters<
        MonitoringChangeDetectorService['detectChanges']
      >[0],
      previousSnapshot,
    );
    const nextSnapshot = this.changeDetector.buildSnapshot(
      checkerResults as Parameters<
        MonitoringChangeDetectorService['buildSnapshot']
      >[0],
      previousSnapshot,
    );

    const score = scanOutcome.scores.scoreTotal;
    const grade = scanOutcome.scores.grade ?? 'F';
    let state: 'HEALTHY' | 'DEGRADED' | 'FAILING' = 'HEALTHY';
    if (score !== null && score < 70) {
      state = 'FAILING';
    } else if (score !== null && score < 90) {
      state = 'DEGRADED';
    }

    const now = new Date();
    const nextScanAt = new Date(now.getTime() + 24 * 3600 * 1000);

    await this.prisma.$transaction(async (tx) => {
      await tx.monitoring_domains.update({
        where: { id: monitor.id },
        data: {
          previous_grade: monitor.current_grade,
          current_score: score,
          current_grade: scanOutcome.scores.grade,
          last_state: state,
          last_good_state: nextSnapshot,
          last_scanned_at: now,
          next_scan_at: nextScanAt,
        },
      });

      await tx.monitoring_history.create({
        data: {
          monitoring_domain_id: monitor.id,
          scan_id: scan.id,
          score,
          grade,
          state,
          changes: changes as unknown as Prisma.InputJsonValue,
        },
      });
    });

    const alertIds = await this.createDeduplicatedAlerts(
      monitor.id,
      monitor.organisation_id,
      monitor.name,
      changes,
    );

    for (const alertId of alertIds) {
      await this.notificationsService.dispatchAlertNotifications(alertId);
    }

    return { outcome: 'completed' };
  }

  private async createDeduplicatedAlerts(
    monitoringDomainId: string,
    organisationId: string,
    domainName: string,
    changes: DetectedMonitoringChange[],
  ): Promise<string[]> {
    const createdAlertIds: string[] = [];

    for (const change of changes) {
      if (change.kind !== 'DEGRADED' && change.kind !== 'RECOVERED') {
        continue;
      }

      const alertType =
        change.kind === 'RECOVERED'
          ? 'RECOVERED'
          : change.checkType === 'DMARC'
            ? 'DMARC_POLICY_CHANGED'
            : change.checkType === 'BLOCKLISTS'
              ? 'BLOCKLISTED'
              : change.checkType === 'DOMAIN_EXPIRY'
                ? 'DOMAIN_EXPIRING'
                : change.checkType === 'FORGOTTEN_SERVICES'
                  ? 'FORGOTTEN_SERVICE'
                  : 'DNS_RECORD_CHANGED';

      const severity =
        change.kind === 'RECOVERED'
          ? 'LOW'
          : change.newStatus === 'FAIL'
            ? 'HIGH'
            : 'MEDIUM';

      const dedupeKey = sha256Hex(
        `${monitoringDomainId}:${alertType}:${change.checkType}:${change.newStatus}:${change.newValue ?? 'null'}`,
      );

      const existing = await this.prisma.alerts.findUnique({
        where: { dedupe_key: dedupeKey },
      });
      if (existing) {
        continue;
      }

      const title =
        change.kind === 'RECOVERED'
          ? `${domainName}: ${change.checkType} recovered`
          : `${domainName}: ${change.checkType} changed to ${change.newStatus}`;

      const body =
        change.kind === 'RECOVERED'
          ? `${change.checkType} for ${domainName} improved from ${change.previousStatus} to ${change.newStatus}.`
          : `${change.checkType} for ${domainName} changed from ${change.previousStatus} to ${change.newStatus}.`;

      const alert = await this.prisma.alerts.create({
        data: {
          organisation_id: organisationId,
          monitoring_domain_id: monitoringDomainId,
          type: alertType,
          severity,
          title,
          body,
          payload: change as unknown as Prisma.InputJsonValue,
          dedupe_key: dedupeKey,
        },
      });
      createdAlertIds.push(alert.id);
    }

    return createdAlertIds;
  }

  private async ensureMonitoringEntitlement(
    organisationId: string,
    userId: string,
  ): Promise<string> {
    const existingSub = await this.prisma.subscriptions.findFirst({
      where: {
        organisation_id: organisationId,
        status: { in: ['ACTIVE', 'TRIALING'] },
        plans: { monitoring_enabled: true, active: true },
      },
      orderBy: { created_at: 'desc' },
    });

    if (existingSub) {
      return existingSub.id;
    }

    const protectProduct = await this.prisma.products.findFirst({
      where: {
        active: true,
        type: 'SUBSCRIPTION',
        plans: { code: 'PROTECT', monitoring_enabled: true, active: true },
      },
    });

    if (!protectProduct || !protectProduct.plan_id) {
      throw new ServiceUnavailableException(
        'Monitoring entitlement plan is not configured in the database.',
      );
    }

    const created = await this.prisma.subscriptions.create({
      data: {
        organisation_id: organisationId,
        user_id: userId,
        product_id: protectProduct.id,
        product_type: protectProduct.type,
        plan_id: protectProduct.plan_id,
        status: 'ACTIVE',
        domain_count: 100,
        unit_amount_minor: 0,
      },
    });

    return created.id;
  }

  private mapMonitoringRecord(row: {
    id: string;
    domain_id: string;
    name: string;
    active: boolean;
    current_score: number | null;
    current_grade: string | null;
    last_state: string;
    last_scanned_at: Date | null;
    next_scan_at: Date | null;
  }) {
    return {
      monitoringDomainId: row.id,
      domainId: row.domain_id,
      domain: row.name,
      active: row.active,
      currentScore: row.current_score,
      currentGrade: row.current_grade,
      lastState: row.last_state,
      lastScannedAt: row.last_scanned_at?.toISOString() ?? null,
      nextScanAt: row.next_scan_at?.toISOString() ?? null,
    };
  }
}
