import { HttpStatus } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Response } from 'express';
import { PrismaService } from '../infrastructure/database/prisma.service';
import { RedisService } from '../infrastructure/redis/redis.service';
import { HealthService } from './health.service';
import { ReadyController } from './ready.controller';

describe('Item 4: ReadyController (/api/ready)', () => {
  const config = {
    get: jest.fn((_k: string, def?: unknown) => def),
  } as unknown as ConfigService;

  function makeRes() {
    const statusMock = jest.fn();
    return {
      statusMock,
      res: { status: statusMock } as unknown as Response,
    };
  }

  it('returns 200 ok when database and redis are up', async () => {
    const prisma = {
      checkConnection: jest.fn().mockResolvedValue(true),
    } as unknown as PrismaService;
    const redis = {
      ping: jest.fn().mockResolvedValue(true),
    } as unknown as RedisService;

    const controller = new ReadyController(
      new HealthService(config, prisma, redis),
    );
    const { res, statusMock } = makeRes();

    const body = await controller.getReadiness(res);
    expect(body).toEqual({
      status: 'ok',
      checks: { database: 'up', redis: 'up' },
    });
    expect(statusMock).not.toHaveBeenCalled();
  });

  it('returns 503 unavailable when database fails without leaking error details', async () => {
    const prisma = {
      checkConnection: jest
        .fn()
        .mockRejectedValue(
          new Error('postgres://user:secret@db.internal:5432 failed'),
        ),
    } as unknown as PrismaService;
    const redis = {
      ping: jest.fn().mockResolvedValue(true),
    } as unknown as RedisService;

    const controller = new ReadyController(
      new HealthService(config, prisma, redis),
    );
    const { res, statusMock } = makeRes();

    const body = await controller.getReadiness(res);
    expect(statusMock).toHaveBeenCalledWith(HttpStatus.SERVICE_UNAVAILABLE);
    expect(body).toEqual({
      status: 'unavailable',
      checks: { database: 'down', redis: 'up' },
    });
    expect(JSON.stringify(body)).not.toContain('secret');
    expect(JSON.stringify(body)).not.toContain('db.internal');
  });

  it('returns 503 unavailable when redis is down', async () => {
    const prisma = {
      checkConnection: jest.fn().mockResolvedValue(true),
    } as unknown as PrismaService;
    const redis = {
      ping: jest.fn().mockResolvedValue(false),
    } as unknown as RedisService;

    const controller = new ReadyController(
      new HealthService(config, prisma, redis),
    );
    const { res, statusMock } = makeRes();

    const body = await controller.getReadiness(res);
    expect(statusMock).toHaveBeenCalledWith(HttpStatus.SERVICE_UNAVAILABLE);
    expect(body).toEqual({
      status: 'unavailable',
      checks: { database: 'up', redis: 'down' },
    });
  });

  it('returns 503 unavailable when a dependency exceeds the 2s timeout', async () => {
    jest.useFakeTimers();
    try {
      const prisma = {
        checkConnection: jest
          .fn()
          .mockImplementation(() => new Promise(() => {})),
      } as unknown as PrismaService;
      const redis = {
        ping: jest.fn().mockResolvedValue(true),
      } as unknown as RedisService;

      const controller = new ReadyController(
        new HealthService(config, prisma, redis),
      );
      const { res, statusMock } = makeRes();

      const pending = controller.getReadiness(res);
      await jest.advanceTimersByTimeAsync(2005);
      const body = await pending;

      expect(statusMock).toHaveBeenCalledWith(HttpStatus.SERVICE_UNAVAILABLE);
      expect(body).toEqual({
        status: 'unavailable',
        checks: { database: 'down', redis: 'up' },
      });
    } finally {
      jest.useRealTimers();
    }
  });
});
