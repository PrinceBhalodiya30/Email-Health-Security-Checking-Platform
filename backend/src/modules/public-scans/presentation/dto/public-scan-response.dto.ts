import { Expose, plainToInstance, Type } from 'class-transformer';
import {
  computeScanProgressPercent,
  PublicScanCheckView,
  PublicScanRecord,
  PublicScanReportView,
  PublicScanScoresView,
  PublicScanStatus,
  PublicScanStatusView,
} from '../../domain/public-scan.entity';

export class PublicScanScoresResponseDto implements PublicScanScoresView {
  @Expose()
  total!: number | null;

  @Expose()
  delivery!: number | null;

  @Expose()
  security!: number | null;

  @Expose()
  grade!: string | null;
}

export class PublicScanCheckResponseDto implements PublicScanCheckView {
  @Expose()
  checkType!: string;

  @Expose()
  category!: string;

  @Expose()
  status!: string;

  @Expose()
  score!: number | null;

  @Expose()
  maxScore!: number | null;

  @Expose()
  summary!: string | null;
}

export class PublicScanStatusResponseDto implements PublicScanStatusView {
  @Expose()
  scanId!: string;

  @Expose()
  domain!: string;

  @Expose()
  status!: PublicScanStatus;

  @Expose()
  progressPercent!: number;

  @Expose()
  requestedAt!: string;

  @Expose()
  startedAt!: string | null;

  @Expose()
  completedAt!: string | null;

  @Expose()
  expiresAt!: string | null;

  @Expose()
  failureReason!: string | null;

  static fromDomain(scan: PublicScanRecord): PublicScanStatusResponseDto {
    return plainToInstance(
      PublicScanStatusResponseDto,
      {
        scanId: scan.id,
        domain: scan.normalizedDomain,
        status: scan.status,
        progressPercent: computeScanProgressPercent(scan.status),
        requestedAt: scan.createdAt.toISOString(),
        startedAt: scan.startedAt ? scan.startedAt.toISOString() : null,
        completedAt: scan.completedAt ? scan.completedAt.toISOString() : null,
        expiresAt: scan.expiresAt ? scan.expiresAt.toISOString() : null,
        failureReason: scan.failureReason,
      },
      { excludeExtraneousValues: true },
    );
  }
}

export class PublicScanReportResponseDto implements PublicScanReportView {
  @Expose()
  scanId!: string;

  @Expose()
  domain!: string;

  @Expose()
  status!: PublicScanStatus;

  @Expose()
  @Type(() => PublicScanScoresResponseDto)
  scores!: PublicScanScoresResponseDto;

  @Expose()
  rulesVersion!: string | null;

  @Expose()
  @Type(() => PublicScanCheckResponseDto)
  checks!: PublicScanCheckResponseDto[];

  @Expose()
  summary!: Record<string, unknown> | null;

  @Expose()
  completedAt!: string | null;

  @Expose()
  expiresAt!: string | null;

  @Expose()
  notice!: string | null;

  static fromDomain(
    scan: PublicScanRecord,
    checks: PublicScanCheckView[],
    summary: Record<string, unknown> | null,
  ): PublicScanReportResponseDto {
    return plainToInstance(
      PublicScanReportResponseDto,
      {
        scanId: scan.id,
        domain: scan.normalizedDomain,
        status: scan.status,
        scores: {
          total: scan.scoreTotal,
          delivery: scan.scoreDelivery,
          security: scan.scoreSecurity,
          grade: scan.grade,
        },
        rulesVersion: scan.rulesVersion,
        checks,
        summary,
        completedAt: scan.completedAt ? scan.completedAt.toISOString() : null,
        expiresAt: scan.expiresAt ? scan.expiresAt.toISOString() : null,
        notice: scan.failureReason,
      },
      { excludeExtraneousValues: true },
    );
  }
}
