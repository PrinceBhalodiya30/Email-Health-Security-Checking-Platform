import { Injectable, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ApiProperty } from '@nestjs/swagger';
import { PrismaService } from '../infrastructure/database/prisma.service';
import { RedisService } from '../infrastructure/redis/redis.service';

export type DependencyState = 'up' | 'down';

export class ReadinessChecksDto {
  @ApiProperty({ enum: ['up', 'down'], example: 'up' })
  database!: DependencyState;

  @ApiProperty({ enum: ['up', 'down'], example: 'up' })
  redis!: DependencyState;
}

export class ReadinessStatusDto {
  @ApiProperty({ enum: ['ok', 'unavailable'], example: 'ok' })
  status!: 'ok' | 'unavailable';

  @ApiProperty({ type: ReadinessChecksDto })
  checks!: ReadinessChecksDto;
}

const READINESS_TIMEOUT_MS = 2000;

async function withTimeoutBool(
  promise: Promise<boolean>,
  timeoutMs: number,
): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), timeoutMs);
      }),
    ]);
  } catch {
    return false;
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

export class HealthStatusDto {
  @ApiProperty({ example: 'ok' })
  status!: 'ok';

  @ApiProperty({ example: 'email-health-api' })
  service!: string;

  @ApiProperty({ example: 'development' })
  environment!: string;

  @ApiProperty({ example: '2026-11-30T09:30:00.000Z' })
  timestamp!: string;

  @ApiProperty({ example: 12.345 })
  uptimeSeconds!: number;
}

@Injectable()
export class HealthService {
  constructor(
    private readonly configService: ConfigService,
    @Optional() private readonly prisma?: PrismaService,
    @Optional() private readonly redis?: RedisService,
  ) {}

  getHealth(): HealthStatusDto {
    return {
      status: 'ok',
      service: 'email-health-api',
      environment: this.configService.get<string>('NODE_ENV', 'development'),
      timestamp: new Date().toISOString(),
      uptimeSeconds: Number(process.uptime().toFixed(3)),
    };
  }

  async getReadiness(): Promise<ReadinessStatusDto> {
    const [dbUp, redisUp] = await Promise.all([
      this.prisma
        ? withTimeoutBool(this.prisma.checkConnection(), READINESS_TIMEOUT_MS)
        : Promise.resolve(false),
      this.redis
        ? withTimeoutBool(this.redis.ping(), READINESS_TIMEOUT_MS)
        : Promise.resolve(false),
    ]);

    const database: DependencyState = dbUp ? 'up' : 'down';
    const redis: DependencyState = redisUp ? 'up' : 'down';

    return {
      status: dbUp && redisUp ? 'ok' : 'unavailable',
      checks: { database, redis },
    };
  }
}
