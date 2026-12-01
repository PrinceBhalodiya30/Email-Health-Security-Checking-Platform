import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { validateEnv } from '../config/env.validation';
import { DatabaseModule } from '../infrastructure/database/database.module';
import { DnsModule } from '../infrastructure/dns/dns.module';
import { EmailModule } from '../infrastructure/email/email.module';
import { QueueModule } from '../infrastructure/queue/queue.module';
import { RedisModule } from '../infrastructure/redis/redis.module';
import { SecurityModule } from '../infrastructure/security/security.module';
import { PUBLIC_SCAN_REPOSITORY } from '../modules/public-scans/domain/public-scan.repository.port';
import { PrismaPublicScanRepository } from '../modules/public-scans/infrastructure/prisma-public-scan.repository';
import { ScannerModule } from '../modules/scanner/scanner.module';
import { DiagnosticsProcessor } from './processors/diagnostics.processor';
import { PublicScanProcessor } from './processors/public-scan.processor';
import { RecurringJobsScheduler } from './schedulers/recurring-jobs.scheduler';

/**
 * WorkerModule hosts background job processors and schedulers (BullMQ)
 * in a separate process without an HTTP server.
 */
@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      validate: validateEnv,
    }),
    DatabaseModule,
    RedisModule,
    QueueModule,
    EmailModule,
    DnsModule,
    SecurityModule,
    ScannerModule,
  ],
  providers: [
    {
      provide: PUBLIC_SCAN_REPOSITORY,
      useClass: PrismaPublicScanRepository,
    },
    DiagnosticsProcessor,
    PublicScanProcessor,
    RecurringJobsScheduler,
  ],
})
export class WorkerModule {}
