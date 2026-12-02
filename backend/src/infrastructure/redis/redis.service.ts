import { Injectable, Logger, OnModuleDestroy } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import Redis from 'ioredis';
import { buildRedisOptions } from './redis.config';

@Injectable()
export class RedisService implements OnModuleDestroy {
  private readonly logger = new Logger(RedisService.name);
  private readonly client: Redis;

  constructor(configService: ConfigService) {
    this.client = new Redis(buildRedisOptions(configService));
    this.client.on('error', (error: Error) => {
      this.logger.warn(`Redis client error: ${error.message}`);
    });
  }

  getClient(): Redis {
    return this.client;
  }

  async ping(): Promise<boolean> {
    try {
      if (this.client.status === 'wait') {
        await this.client.connect();
      }
      const response = await this.client.ping();
      return response === 'PONG';
    } catch {
      return false;
    }
  }

  async recordScanCheckCompleted(
    scanId: string,
    checkType: string,
  ): Promise<void> {
    try {
      if (this.client.status === 'wait') {
        await this.client.connect();
      }
      const key = `scan:progress:${scanId}`;
      await this.client.sadd(key, checkType);
      await this.client.expire(key, 600);
    } catch {
      // Progress tracking is best-effort; never fail a scan on Redis error
    }
  }

  async getScanCompletedChecks(scanId: string): Promise<string[]> {
    try {
      if (this.client.status === 'wait') {
        await this.client.connect();
      }
      return await this.client.smembers(`scan:progress:${scanId}`);
    } catch {
      return [];
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.client.status !== 'end') {
      await this.client.quit().catch(() => {
        this.client.disconnect();
      });
    }
  }
}
