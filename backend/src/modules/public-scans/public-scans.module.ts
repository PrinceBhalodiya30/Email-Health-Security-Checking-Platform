import { Module } from '@nestjs/common';
import { DomainValidatorService } from '../../common/domain/domain-validator.service';
import { CreatePublicScanUseCase } from './application/create-public-scan.use-case';
import { GetPublicScanReportUseCase } from './application/get-public-scan-report.use-case';
import { GetPublicScanStatusUseCase } from './application/get-public-scan-status.use-case';
import { PUBLIC_SCAN_QUEUE_PORT } from './domain/public-scan-queue.port';
import { PUBLIC_SCAN_REPOSITORY } from './domain/public-scan.repository.port';
import { BullmqPublicScanQueueAdapter } from './infrastructure/bullmq-public-scan-queue.adapter';
import { PrismaPublicScanRepository } from './infrastructure/prisma-public-scan.repository';
import { PublicScansController } from './presentation/public-scans.controller';

@Module({
  controllers: [PublicScansController],
  providers: [
    DomainValidatorService,
    CreatePublicScanUseCase,
    GetPublicScanStatusUseCase,
    GetPublicScanReportUseCase,
    {
      provide: PUBLIC_SCAN_REPOSITORY,
      useClass: PrismaPublicScanRepository,
    },
    {
      provide: PUBLIC_SCAN_QUEUE_PORT,
      useClass: BullmqPublicScanQueueAdapter,
    },
  ],
  exports: [PUBLIC_SCAN_REPOSITORY],
})
export class PublicScansModule {}
