import { Inject, Injectable, Optional } from '@nestjs/common';
import { RedisService } from '../../../infrastructure/redis/redis.service';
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
    @Optional()
    private readonly redisService?: RedisService,
  ) {}

  async execute(
    scanId: string,
    accessToken: string | undefined,
  ): Promise<PublicScanStatusView> {
    const scan = await this.scanRepository.findById(scanId);
    const verified = assertValidPublicScanAccess(scan, accessToken);

    const completedChecks =
      verified.status === 'RUNNING'
        ? ((await this.redisService?.getScanCompletedChecks(verified.id)) ?? [])
        : [];

    return PublicScanStatusResponseDto.fromDomain(verified, completedChecks);
  }
}
