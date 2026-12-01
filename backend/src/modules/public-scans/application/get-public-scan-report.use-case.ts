import { Inject, Injectable } from '@nestjs/common';
import {
  assertValidPublicScanAccess,
  PublicScanReportView,
} from '../domain/public-scan.entity';
import { ScanReportNotReadyError } from '../domain/public-scan.errors';
import {
  PUBLIC_SCAN_REPOSITORY,
  PublicScanRepositoryPort,
} from '../domain/public-scan.repository.port';
import { PublicScanReportResponseDto } from '../presentation/dto/public-scan-response.dto';

@Injectable()
export class GetPublicScanReportUseCase {
  constructor(
    @Inject(PUBLIC_SCAN_REPOSITORY)
    private readonly scanRepository: PublicScanRepositoryPort,
  ) {}

  async execute(
    scanId: string,
    accessToken: string | undefined,
  ): Promise<PublicScanReportView> {
    const record = await this.scanRepository.findWithReportById(scanId);
    const verified = assertValidPublicScanAccess(
      record ? record.scan : null,
      accessToken,
    );

    if (verified.status === 'QUEUED' || verified.status === 'RUNNING') {
      throw new ScanReportNotReadyError(verified.status);
    }

    return PublicScanReportResponseDto.fromDomain(
      verified,
      record ? record.checks : [],
      record ? record.summary : null,
    );
  }
}
