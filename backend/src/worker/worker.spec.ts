import { BullRegistrar, getQueueToken } from '@nestjs/bullmq';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { PrismaService } from '../infrastructure/database/prisma.service';
import {
  DIAGNOSTICS_QUEUE,
  PUBLIC_SCANS_QUEUE,
} from '../infrastructure/queue/queue.constants';
import { RedisService } from '../infrastructure/redis/redis.service';
import { WorkerModule } from './worker.module';

describe('WorkerModule', () => {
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

  it('boots as an application context without an HTTP server', async () => {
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

    const app = moduleRef.createNestApplication();
    await app.init();

    const configService = app.get(ConfigService);
    expect(configService.get<string>('REDIS_HOST')).toBe('localhost');

    await app.close();
  });
});
