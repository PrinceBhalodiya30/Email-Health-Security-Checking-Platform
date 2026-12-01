import { InjectQueue } from '@nestjs/bullmq';
import { Injectable } from '@nestjs/common';
import { Queue } from 'bullmq';
import { RedisService } from '../redis/redis.service';
import { DIAGNOSTICS_QUEUE } from './queue.constants';

export interface QueueHealthReport {
  redisConnected: boolean;
  queueName: string;
  counts?: Record<string, number>;
}

export interface FailedJobSummary {
  id: string | undefined;
  name: string;
  failedReason: string;
  attemptsMade: number;
  timestamp: number;
}

@Injectable()
export class QueueHealthService {
  constructor(
    private readonly redisService: RedisService,
    @InjectQueue(DIAGNOSTICS_QUEUE)
    private readonly diagnosticsQueue: Queue,
  ) {}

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
