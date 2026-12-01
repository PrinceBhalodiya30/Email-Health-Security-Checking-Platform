import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { PrismaClient } from '@prisma/client';

@Injectable()
export class PrismaService
  extends PrismaClient
  implements OnModuleInit, OnModuleDestroy
{
  private readonly logger = new Logger(PrismaService.name);

  constructor() {
    super({
      log: ['warn', 'error'],
    });
  }

  async onModuleInit(): Promise<void> {
    try {
      await this.$connect();
      this.logger.log('PostgreSQL connection established via Prisma');
    } catch (error) {
      const reason =
        error instanceof Error ? error.name : 'UnknownDatabaseError';
      this.logger.error(
        `Failed to connect to PostgreSQL via Prisma (${reason})`,
      );
      throw new Error(`Database connection failed (${reason})`, {
        cause: error,
      });
    }
  }

  async onModuleDestroy(): Promise<void> {
    await this.$disconnect();
    this.logger.log('PostgreSQL connection closed');
  }

  async checkConnection(): Promise<boolean> {
    await this.$queryRaw`SELECT 1`;
    return true;
  }
}
