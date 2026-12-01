import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { RedisService } from '../redis/redis.service';

export interface RateLimitResult {
  allowed: boolean;
  current: number;
  limit: number;
  retryAfterSeconds: number;
}

interface MemoryBucket {
  count: number;
  resetAtMs: number;
}

// Atomic INCR + EXPIRE + TTL in a single Redis round-trip
const RATE_LIMIT_LUA_SCRIPT = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
if ttl < 0 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
  ttl = tonumber(ARGV[1])
end
return {current, ttl}
`;

@Injectable()
export class RateLimitService {
  private readonly logger = new Logger(RateLimitService.name);
  private readonly memoryBuckets = new Map<string, MemoryBucket>();

  constructor(
    private readonly redisService: RedisService,
    private readonly configService: ConfigService,
  ) {}

  async consume(
    key: string,
    limit: number,
    windowSeconds: number,
  ): Promise<RateLimitResult> {
    const isProduction =
      this.configService.get<string>('NODE_ENV', 'development') ===
      'production';

    const redisAvailable = await this.redisService.ping();

    if (redisAvailable) {
      try {
        const redis = this.redisService.getClient();
        const rawResult = (await redis.eval(
          RATE_LIMIT_LUA_SCRIPT,
          1,
          key,
          String(windowSeconds),
        )) as [number, number];

        const current = Number(rawResult[0]);
        const ttl = Number(rawResult[1]);
        const retryAfterSeconds = ttl > 0 ? ttl : windowSeconds;

        return {
          allowed: current <= limit,
          current,
          limit,
          retryAfterSeconds,
        };
      } catch (error) {
        const reason = error instanceof Error ? error.message : 'unknown error';
        if (isProduction) {
          this.logger.error(
            `Shared Redis rate limiter failed in production: ${reason}`,
          );
          throw new ServiceUnavailableException(
            'Rate limiting service is temporarily unavailable',
          );
        }
        this.logger.warn(`Redis rate-limit fallback to memory: ${reason}`);
      }
    } else if (isProduction) {
      this.logger.error(
        'Shared Redis rate limiter is unavailable in production',
      );
      throw new ServiceUnavailableException(
        'Rate limiting service is temporarily unavailable',
      );
    }

    return this.consumeInMemory(key, limit, windowSeconds);
  }

  private consumeInMemory(
    key: string,
    limit: number,
    windowSeconds: number,
  ): RateLimitResult {
    const now = Date.now();
    this.evictExpiredMemoryBuckets(now);

    const existing = this.memoryBuckets.get(key);
    if (!existing || existing.resetAtMs <= now) {
      const resetAtMs = now + windowSeconds * 1000;
      this.memoryBuckets.set(key, { count: 1, resetAtMs });
      return {
        allowed: 1 <= limit,
        current: 1,
        limit,
        retryAfterSeconds: windowSeconds,
      };
    }

    existing.count += 1;
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((existing.resetAtMs - now) / 1000),
    );
    return {
      allowed: existing.count <= limit,
      current: existing.count,
      limit,
      retryAfterSeconds,
    };
  }

  private evictExpiredMemoryBuckets(nowMs: number): void {
    if (this.memoryBuckets.size < 1000) {
      return;
    }
    for (const [k, bucket] of this.memoryBuckets.entries()) {
      if (bucket.resetAtMs <= nowMs) {
        this.memoryBuckets.delete(k);
      }
    }
  }
}
