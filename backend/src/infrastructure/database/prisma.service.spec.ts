import { BullRegistrar, getQueueToken } from '@nestjs/bullmq';
import { Test } from '@nestjs/testing';
import { ApiModule } from '../../api/api.module';
import { WorkerModule } from '../../worker/worker.module';
import {
  DIAGNOSTICS_QUEUE,
  PUBLIC_SCANS_QUEUE,
} from '../queue/queue.constants';
import { RedisService } from '../redis/redis.service';
import { PrismaService } from './prisma.service';

describe('DatabaseModule & PrismaService (integration)', () => {
  it('initializes PrismaService in ApiModule and reads existing metadata', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [ApiModule],
    }).compile();

    const app = moduleRef.createNestApplication();
    await app.init();

    const prisma = app.get(PrismaService);
    await expect(prisma.checkConnection()).resolves.toBe(true);

    const plans = await prisma.plans.findMany({
      select: { code: true },
      orderBy: { code: 'asc' },
    });
    expect(plans.length).toBeGreaterThanOrEqual(1);

    await app.close();
  });

  it('initializes PrismaService in WorkerModule', async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [WorkerModule],
    })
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

    const prisma = app.get(PrismaService);
    await expect(prisma.checkConnection()).resolves.toBe(true);

    await app.close();
  });
});
