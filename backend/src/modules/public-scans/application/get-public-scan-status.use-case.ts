import { Inject, Injectable } from '@nestjs/common';
import {
  assertValidPublicScanAccess,
  PublicScanStatusView,
} from '../domain/public-scan.entity';
import {
  PUBLIC_SCAN_REPOSITORY,
  PublicScanRepositoryPort,
} from '../domain/public-scan.repository.port';
import { PublicScanStatusResponseDto } from '../presentation/dto/public-scan-response.dto';

export type { PublicScanStatusView };

@Injectable()
export class GetPublicScanStatusUseCase {
  constructor(
    @Inject(PUBLIC_SCAN_REPOSITORY)
    private readonly scanRepository: PublicScanRepositoryPort,
  ) {}

  async execute(
    scanId: string,
    accessToken: string | undefined,
  ): Promise<PublicScanStatusView> {
    const scan = await this.scanRepository.findById(scanId);
    const verified = assertValidPublicScanAccess(scan, accessToken);

    return PublicScanStatusResponseDto.fromDomain(verified);
  }
}
