import { ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { RedisService } from '../redis/redis.service';
import { RateLimitService } from './rate-limit.service';

describe('RateLimitService', () => {
  function makeConfig(nodeEnv: string): ConfigService {
    return {
      get: jest.fn((key: string, fallback?: unknown) =>
        key === 'NODE_ENV' ? nodeEnv : fallback,
      ),
    } as unknown as ConfigService;
  }

  it('uses atomic Redis Lua script when Redis is available', async () => {
    const evalMock = jest.fn().mockResolvedValue([2, 3590]);
    const redisService = {
      ping: jest.fn().mockResolvedValue(true),
      getClient: jest.fn().mockReturnValue({ eval: evalMock }),
    } as unknown as RedisService;

    const service = new RateLimitService(
      redisService,
      makeConfig('production'),
    );
    const result = await service.consume('ratelimit:test', 5, 3600);

    expect(evalMock).toHaveBeenCalledTimes(1);
    expect(result).toEqual({
      allowed: true,
      current: 2,
      limit: 5,
      retryAfterSeconds: 3590,
    });
  });

  it('fails closed in production when Redis is unavailable', async () => {
    const redisService = {
      ping: jest.fn().mockResolvedValue(false),
    } as unknown as RedisService;

    const service = new RateLimitService(
      redisService,
      makeConfig('production'),
    );

    await expect(service.consume('ratelimit:test', 5, 3600)).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('falls back to in-memory bucket in development/test when Redis is unavailable', async () => {
    const redisService = {
      ping: jest.fn().mockResolvedValue(false),
    } as unknown as RedisService;

    const service = new RateLimitService(
      redisService,
      makeConfig('development'),
    );

    const first = await service.consume('ratelimit:dev', 1, 60);
    const second = await service.consume('ratelimit:dev', 1, 60);

    expect(first.allowed).toBe(true);
    expect(second.allowed).toBe(false);
  });
});
