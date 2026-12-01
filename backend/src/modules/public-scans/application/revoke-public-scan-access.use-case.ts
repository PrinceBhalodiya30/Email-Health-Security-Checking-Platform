import { Inject, Injectable } from '@nestjs/common';
import { assertValidPublicScanAccess } from '../domain/public-scan.entity';
import {
  PUBLIC_SCAN_REPOSITORY,
  PublicScanRepositoryPort,
} from '../domain/public-scan.repository.port';

@Injectable()
export class RevokePublicScanAccessUseCase {
  constructor(
    @Inject(PUBLIC_SCAN_REPOSITORY)
    private readonly scanRepository: PublicScanRepositoryPort,
  ) {}

  async execute(
    scanId: string,
    accessToken: string | undefined,
  ): Promise<{ revoked: true }> {
    const scan = await this.scanRepository.findById(scanId);
    const verified = assertValidPublicScanAccess(scan, accessToken);

    if (this.scanRepository.revokeAccessToken) {
      await this.scanRepository.revokeAccessToken(verified.id);
    }

    return { revoked: true };
  }
}
