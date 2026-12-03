import { InjectQueue } from '@nestjs/bullmq';
import { Injectable, Optional } from '@nestjs/common';
import { Queue } from 'bullmq';
import { RedisService } from '../redis/redis.service';
import {
  DIAGNOSTICS_QUEUE,
  MONITORING_QUEUE,
  NOTIFICATIONS_QUEUE,
  PUBLIC_SCANS_QUEUE,
} from './queue.constants';

export interface QueueHealthReport {
  redisConnected: boolean;
  queueName: string;
  counts?: Record<string, number>;
}

export interface FailedJobSummary {
  id: string | undefined;
  queueName?: string;
  name: string;
  failedReason: string;
  attemptsMade: number;
  timestamp: number;
}

export interface AllQueuesHealthSnapshot {
  redisConnected: boolean;
  queues: Array<{
    queueName: string;
    counts: Record<string, number>;
    recentFailedJobs: FailedJobSummary[];
  }>;
}

@Injectable()
export class QueueHealthService {
  constructor(
    private readonly redisService: RedisService,
    @InjectQueue(DIAGNOSTICS_QUEUE)
    private readonly diagnosticsQueue: Queue,
    @Optional()
    @InjectQueue(PUBLIC_SCANS_QUEUE)
    private readonly publicScansQueue?: Queue,
    @Optional()
    @InjectQueue(MONITORING_QUEUE)
    private readonly monitoringQueue?: Queue,
    @Optional()
    @InjectQueue(NOTIFICATIONS_QUEUE)
    private readonly notificationsQueue?: Queue,
  ) {}

  async getAllQueuesHealth(failedLimit = 10): Promise<AllQueuesHealthSnapshot> {
    const redisConnected = await this.redisService.ping();
    const entries: Array<{ name: string; queue: Queue | undefined }> = [
      { name: PUBLIC_SCANS_QUEUE, queue: this.publicScansQueue },
      { name: MONITORING_QUEUE, queue: this.monitoringQueue },
      { name: NOTIFICATIONS_QUEUE, queue: this.notificationsQueue },
      { name: DIAGNOSTICS_QUEUE, queue: this.diagnosticsQueue },
    ];

    if (!redisConnected) {
      return {
        redisConnected: false,
        queues: entries
          .filter((e) => Boolean(e.queue))
          .map((e) => ({
            queueName: e.name,
            counts: {},
            recentFailedJobs: [],
          })),
      };
    }

    const queues = await Promise.all(
      entries
        .filter((e): e is { name: string; queue: Queue } => Boolean(e.queue))
        .map(async ({ name, queue }) => {
          const [counts, failed] = await Promise.all([
            queue.getJobCounts(
              'waiting',
              'active',
              'completed',
              'failed',
              'delayed',
            ),
            queue.getFailed(0, failedLimit - 1),
          ]);
          return {
            queueName: name,
            counts,
            recentFailedJobs: failed.map((job) => ({
              id: job.id,
              queueName: name,
              name: job.name,
              failedReason: job.failedReason || 'Unknown error',
              attemptsMade: job.attemptsMade,
              timestamp: job.timestamp,
            })),
          };
        }),
    );

    return {
      redisConnected: true,
      queues,
    };
  }

  async getHealth(): Promise<QueueHealthReport> {
    const redisConnected = await this.redisService.ping();
    if (!redisConnected) {
      return {
        redisConnected: false,
        queueName: DIAGNOSTICS_QUEUE,
      };
    }

    const counts = await this.diagnosticsQueue.getJobCounts(
      'waiting',
      'active',
      'completed',
      'failed',
      'delayed',
    );

    return {
      redisConnected: true,
      queueName: DIAGNOSTICS_QUEUE,
      counts,
    };
  }

  async getFailedJobs(limit = 20): Promise<FailedJobSummary[]> {
    const redisConnected = await this.redisService.ping();
    if (!redisConnected) {
      return [];
    }

    const failed = await this.diagnosticsQueue.getFailed(0, limit - 1);
    return failed.map((job) => ({
      id: job.id,
      name: job.name,
      failedReason: job.failedReason,
      attemptsMade: job.attemptsMade,
      timestamp: job.timestamp,
    }));
  }
}
