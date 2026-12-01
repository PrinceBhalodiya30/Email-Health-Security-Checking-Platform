import { Inject, Injectable, Optional } from '@nestjs/common';
import { BasicRecommendationEngine } from '../../remediation/application/basic-recommendation.engine';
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
  private readonly recommendationEngine: BasicRecommendationEngine;

  constructor(
    @Inject(PUBLIC_SCAN_REPOSITORY)
    private readonly scanRepository: PublicScanRepositoryPort,
    @Optional() recommendationEngine?: BasicRecommendationEngine,
  ) {
    this.recommendationEngine =
      recommendationEngine ?? new BasicRecommendationEngine();
  }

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

    const checks = record ? record.checks : [];
    const findings = record ? record.findings : [];
    const recommendations = this.recommendationEngine.generate(
      checks.map((c) => ({
        checkType: c.checkType,
        status: c.status,
        summary: c.summary,
        observedValue: c.observedValue,
        recommendationCode: c.recommendationCode,
        evidence: c.evidenceSummary,
      })),
      findings,
    );

    return PublicScanReportResponseDto.fromDomain(
      verified,
      checks,
      findings,
      recommendations,
      record ? record.summary : null,
    );
  }
}
