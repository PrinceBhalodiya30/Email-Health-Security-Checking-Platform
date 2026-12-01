import { BullRegistrar, getQueueToken } from '@nestjs/bullmq';
import { Test } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../infrastructure/database/prisma.service';
import {
  DIAGNOSTICS_QUEUE,
  PUBLIC_SCANS_QUEUE,
} from '../infrastructure/queue/queue.constants';
import { RedisService } from '../infrastructure/redis/redis.service';
import { DiagnosticsProcessor } from '../worker/processors/diagnostics.processor';
import { PublicScanProcessor } from '../worker/processors/public-scan.processor';
import { RecurringJobsScheduler } from '../worker/schedulers/recurring-jobs.scheduler';
import { WorkerModule } from '../worker/worker.module';
import { ApiModule } from './api.module';

describe('API & Worker Process Separation', () => {
  const originalEnv = process.env;

  beforeEach(() => {
    process.env = {
      ...originalEnv,
      NODE_ENV: 'test',
      API_PORT: '3000',
      DATABASE_URL:
        'postgresql://user:pass@localhost:5432/email_health_platform',
      REDIS_HOST: 'localhost',
      REDIS_PORT: '6379',
    };
  });

  afterEach(() => {
    process.env = originalEnv;
  });

  it('ApiModule does NOT register BullMQ processors or worker schedulers', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [ApiModule],
    })
      .overrideProvider(PrismaService)
      .useValue({ onModuleInit: jest.fn(), onModuleDestroy: jest.fn() })
      .overrideProvider(RedisService)
      .useValue({
        ping: jest.fn().mockResolvedValue(false),
        onModuleDestroy: jest.fn(),
      })
      .compile();

    expect(() => moduleRef.get(DiagnosticsProcessor)).toThrow();
    expect(() => moduleRef.get(PublicScanProcessor)).toThrow();
    expect(() => moduleRef.get(RecurringJobsScheduler)).toThrow();
    expect(moduleRef.get(ConfigService)).toBeDefined();

    await moduleRef.close();
  });

  it('WorkerModule registers DiagnosticsProcessor and RecurringJobsScheduler using shared ConfigService', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [WorkerModule],
    })
      .overrideProvider(PrismaService)
      .useValue({ onModuleInit: jest.fn(), onModuleDestroy: jest.fn() })
      .overrideProvider(RedisService)
      .useValue({
        ping: jest.fn().mockResolvedValue(false),
        onModuleDestroy: jest.fn(),
      })
      .overrideProvider(BullRegistrar)
      .useValue({ onModuleInit: jest.fn(), onModuleDestroy: jest.fn() })
      .overrideProvider(getQueueToken(DIAGNOSTICS_QUEUE))
      .useValue({ upsertJobScheduler: jest.fn(), close: jest.fn() })
      .overrideProvider(getQueueToken(PUBLIC_SCANS_QUEUE))
      .useValue({ upsertJobScheduler: jest.fn(), close: jest.fn() })
      .compile();

    expect(moduleRef.get(DiagnosticsProcessor)).toBeInstanceOf(
      DiagnosticsProcessor,
    );
    expect(moduleRef.get(PublicScanProcessor)).toBeInstanceOf(
      PublicScanProcessor,
    );
    expect(moduleRef.get(RecurringJobsScheduler)).toBeInstanceOf(
      RecurringJobsScheduler,
    );
    expect(moduleRef.get(ConfigService).get<string>('REDIS_HOST')).toBe(
      'localhost',
    );

    await moduleRef.close();
  });
});
