import { Queue } from 'bullmq';
import {
  DIAGNOSTICS_JOBS,
  PUBLIC_SCAN_JOBS,
} from '../../infrastructure/queue/queue.constants';
import { RedisService } from '../../infrastructure/redis/redis.service';
import {
  DIAGNOSTICS_HEARTBEAT_SCHEDULER_ID,
  PUBLIC_SCANS_CLEANUP_SCHEDULER_ID,
  RecurringJobsScheduler,
} from './recurring-jobs.scheduler';

describe('RecurringJobsScheduler', () => {
  it('registers recurring jobs via upsertJobScheduler when Redis is reachable', async () => {
    const upsertDiag = jest.fn().mockResolvedValue(undefined);
    const upsertPublic = jest.fn().mockResolvedValue(undefined);
    const diagQueue = { upsertJobScheduler: upsertDiag } as unknown as Queue;
    const publicQueue = {
      upsertJobScheduler: upsertPublic,
    } as unknown as Queue;
    const redisService = {
      ping: jest.fn().mockResolvedValue(true),
    } as unknown as RedisService;

    const scheduler = new RecurringJobsScheduler(
      diagQueue,
      publicQueue,
      redisService,
    );
    await scheduler.onModuleInit();

    expect(upsertDiag).toHaveBeenCalledWith(
      DIAGNOSTICS_HEARTBEAT_SCHEDULER_ID,
      { every: 15 * 60 * 1_000 },
      expect.objectContaining({
        name: DIAGNOSTICS_JOBS.RECURRING_HEARTBEAT,
      }),
    );
    expect(upsertPublic).toHaveBeenCalledWith(
      PUBLIC_SCANS_CLEANUP_SCHEDULER_ID,
      { every: 60 * 60 * 1_000 },
      expect.objectContaining({
        name: PUBLIC_SCAN_JOBS.CLEANUP_EXPIRED_SCANS,
      }),
    );
  });

  it('skips registration gracefully when Redis is unreachable', async () => {
    const upsertDiag = jest.fn();
    const upsertPublic = jest.fn();
    const diagQueue = { upsertJobScheduler: upsertDiag } as unknown as Queue;
    const publicQueue = {
      upsertJobScheduler: upsertPublic,
    } as unknown as Queue;
    const redisService = {
      ping: jest.fn().mockResolvedValue(false),
    } as unknown as RedisService;

    const scheduler = new RecurringJobsScheduler(
      diagQueue,
      publicQueue,
      redisService,
    );
    await scheduler.onModuleInit();

    expect(upsertDiag).not.toHaveBeenCalled();
    expect(upsertPublic).not.toHaveBeenCalled();
  });
});
