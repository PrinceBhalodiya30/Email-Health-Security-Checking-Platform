import { InjectQueue } from '@nestjs/bullmq';
import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { Queue } from 'bullmq';
import {
  DIAGNOSTICS_JOBS,
  DIAGNOSTICS_QUEUE,
  PUBLIC_SCAN_JOBS,
  PUBLIC_SCANS_QUEUE,
} from '../../infrastructure/queue/queue.constants';
import {
  CleanupExpiredScansPayload,
  RecurringHeartbeatPayload,
} from '../../infrastructure/queue/queue.types';
import { RedisService } from '../../infrastructure/redis/redis.service';

export const DIAGNOSTICS_HEARTBEAT_SCHEDULER_ID =
  'diagnostics-heartbeat-scheduler';
export const PUBLIC_SCANS_CLEANUP_SCHEDULER_ID =
  'public-scans-cleanup-scheduler';

/**
 * Worker-only recurring job scheduler.
 * Uses BullMQ upsertJobScheduler so multiple worker instances never create duplicate schedules.
 */
@Injectable()
export class RecurringJobsScheduler implements OnModuleInit {
  private readonly logger = new Logger(RecurringJobsScheduler.name);

  constructor(
    @InjectQueue(DIAGNOSTICS_QUEUE)
    private readonly diagnosticsQueue: Queue,
    @InjectQueue(PUBLIC_SCANS_QUEUE)
    private readonly publicScansQueue: Queue,
    private readonly redisService: RedisService,
  ) {}

  async onModuleInit(): Promise<void> {
    const redisReachable = await this.redisService.ping();
    if (!redisReachable) {
      this.logger.warn(
        'Redis is not reachable; skipping recurring job scheduler registration',
      );
      return;
    }

    await this.registerSchedules();
  }

  async registerSchedules(): Promise<void> {
    const heartbeatPayload: RecurringHeartbeatPayload = {
      correlationId: 'scheduled-heartbeat',
      idempotencyKey: DIAGNOSTICS_HEARTBEAT_SCHEDULER_ID,
      requestedAt: new Date().toISOString(),
      source: 'worker-scheduler',
    };

    await this.diagnosticsQueue.upsertJobScheduler(
      DIAGNOSTICS_HEARTBEAT_SCHEDULER_ID,
      { every: 15 * 60 * 1_000 },
      {
        name: DIAGNOSTICS_JOBS.RECURRING_HEARTBEAT,
        data: heartbeatPayload,
      },
    );

    const cleanupPayload: CleanupExpiredScansPayload = {
      correlationId: 'scheduled-public-scan-cleanup',
      idempotencyKey: PUBLIC_SCANS_CLEANUP_SCHEDULER_ID,
      requestedAt: new Date().toISOString(),
      batchSize: 500,
    };

    await this.publicScansQueue.upsertJobScheduler(
      PUBLIC_SCANS_CLEANUP_SCHEDULER_ID,
      { every: 60 * 60 * 1_000 },
      {
        name: PUBLIC_SCAN_JOBS.CLEANUP_EXPIRED_SCANS,
        data: cleanupPayload,
      },
    );

    this.logger.log(
      `Registered recurring schedulers "${DIAGNOSTICS_HEARTBEAT_SCHEDULER_ID}" and "${PUBLIC_SCANS_CLEANUP_SCHEDULER_ID}"`,
    );
  }
}
