import {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import { ScanAccessDeniedError } from './public-scan.errors';

export type PublicScanStatus =
  'QUEUED' | 'RUNNING' | 'COMPLETE' | 'PARTIAL' | 'FAILED';

export interface PublicScanRecord {
  id: string;
  organisationId: string | null;
  userId: string | null;
  normalizedDomain: string;
  status: PublicScanStatus;
  scoreTotal: number | null;
  scoreDelivery: number | null;
  scoreSecurity: number | null;
  grade: string | null;
  rulesVersion: string | null;
  failureReason: string | null;
  accessTokenHash: string | null;
  accessRevokedAt: Date | null;
  correlationId: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
  expiresAt: Date | null;
}

export interface PublicScanCheckView {
  checkType: string;
  category: string;
  status: string;
  score: number | null;
  maxScore: number | null;
  summary: string | null;
}

export interface PublicScanScoresView {
  total: number | null;
  delivery: number | null;
  security: number | null;
  grade: string | null;
}

export interface PublicScanStatusView {
  scanId: string;
  domain: string;
  status: PublicScanStatus;
  progressPercent: number;
  requestedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  expiresAt: string | null;
  failureReason: string | null;
}

export interface PublicScanReportView {
  scanId: string;
  domain: string;
  status: PublicScanStatus;
  scores: PublicScanScoresView;
  rulesVersion: string | null;
  checks: PublicScanCheckView[];
  summary: Record<string, unknown> | null;
  completedAt: string | null;
  expiresAt: string | null;
  notice: string | null;
}

export function generateCapabilityToken(): {
  rawToken: string;
  tokenHash: string;
} {
  const rawToken = randomBytes(32).toString('hex');
  return {
    rawToken,
    tokenHash: hashCapabilityToken(rawToken),
  };
}

export function hashCapabilityToken(rawToken: string): string {
  return createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

export function hashClientIp(ip: string, secret: string): string {
  return createHmac('sha256', secret).update(ip, 'utf8').digest('hex');
}

export function assertValidPublicScanAccess(
  scan: PublicScanRecord | null,
  rawToken: string | undefined,
  now: Date = new Date(),
): PublicScanRecord {
  if (!scan || !rawToken || rawToken.trim().length === 0) {
    throw new ScanAccessDeniedError();
  }

  if (!scan.accessTokenHash) {
    throw new ScanAccessDeniedError();
  }

  if (scan.accessRevokedAt !== null) {
    throw new ScanAccessDeniedError();
  }

  if (scan.expiresAt !== null && scan.expiresAt.getTime() <= now.getTime()) {
    throw new ScanAccessDeniedError();
  }

  const providedHash = hashCapabilityToken(rawToken.trim());
  const expectedBuf = Buffer.from(scan.accessTokenHash, 'hex');
  const providedBuf = Buffer.from(providedHash, 'hex');

  if (
    expectedBuf.length !== providedBuf.length ||
    !timingSafeEqual(expectedBuf, providedBuf)
  ) {
    throw new ScanAccessDeniedError();
  }

  return scan;
}

export function computeScanProgressPercent(status: PublicScanStatus): number {
  switch (status) {
    case 'QUEUED':
      return 10;
    case 'RUNNING':
      return 50;
    case 'COMPLETE':
    case 'PARTIAL':
    case 'FAILED':
      return 100;
  }
}
