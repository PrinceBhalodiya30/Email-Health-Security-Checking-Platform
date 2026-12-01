import { ConfigService } from '@nestjs/config';
import type { ConnectionOptions } from 'bullmq';
import type { RedisOptions } from 'ioredis';

export function buildRedisOptions(configService: ConfigService): RedisOptions {
  const host = configService.get<string>('REDIS_HOST', 'localhost');
  const port = configService.get<number>('REDIS_PORT', 6379);
  const password = configService.get<string>('REDIS_PASSWORD');

  return {
    host,
    port,
    ...(password && password.trim().length > 0 ? { password } : {}),
    maxRetriesPerRequest: null,
    enableReadyCheck: false,
    lazyConnect: true,
  };
}

export function buildBullmqConnectionOptions(
  configService: ConfigService,
): ConnectionOptions {
  const host = configService.get<string>('REDIS_HOST', 'localhost');
  const port = configService.get<number>('REDIS_PORT', 6379);
  const password = configService.get<string>('REDIS_PASSWORD');

  return {
    host,
    port,
    ...(password && password.trim().length > 0 ? { password } : {}),
    maxRetriesPerRequest: null,
    enableReadyCheck: false,
  };
}
