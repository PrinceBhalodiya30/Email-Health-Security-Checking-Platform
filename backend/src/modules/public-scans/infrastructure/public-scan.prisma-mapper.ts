import {
  scan_checks as PrismaScanCheckRow,
  scans as PrismaScanRow,
} from '@prisma/client';
import {
  PublicScanCheckView,
  PublicScanRecord,
} from '../domain/public-scan.entity';

export function mapPrismaScanToDomain(row: PrismaScanRow): PublicScanRecord {
  return {
    id: row.id,
    organisationId: row.organisation_id,
    userId: row.user_id,
    normalizedDomain: row.normalized_domain,
    status: row.status,
    scoreTotal: row.score_total,
    scoreDelivery: row.score_delivery,
    scoreSecurity: row.score_security,
    grade: row.grade,
    rulesVersion: row.rules_version,
    failureReason: row.failure_reason,
    accessTokenHash: row.access_token_hash,
    accessRevokedAt: row.access_revoked_at,
    correlationId: row.correlation_id,
    startedAt: row.started_at,
    completedAt: row.completed_at,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

export function mapPrismaScanCheckToDomain(
  row: PrismaScanCheckRow,
): PublicScanCheckView {
  return {
    checkType: row.check_type,
    category: row.category,
    status: row.status,
    score: row.score,
    maxScore: row.max_score,
    summary: row.summary,
  };
}
