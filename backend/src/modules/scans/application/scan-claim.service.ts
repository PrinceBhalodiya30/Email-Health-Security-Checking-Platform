import { timingSafeEqual } from 'node:crypto';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import { hashIp, sha256Hex } from '../../auth/domain/auth.types';
import { ConfigService } from '@nestjs/config';
import { PublicScanReportView } from '../../public-scans/domain/public-scan.entity';
import {
  mapPrismaFindingToDomain,
  mapPrismaScanCheckToDomain,
  mapPrismaScanToDomain,
} from '../../public-scans/infrastructure/public-scan.prisma-mapper';
import { PublicScanReportResponseDto } from '../../public-scans/presentation/dto/public-scan-response.dto';
import { BasicRecommendationEngine } from '../../remediation/application/basic-recommendation.engine';
import { ListScanHistoryQueryDto } from '../presentation/dto/scans.dto';

export interface ClaimScanInput {
  scanId: string;
  capabilityToken: string;
  userId: string;
  targetOrganisationId: string;
  clientIp: string;
}

export interface ClaimScanResult {
  scanId: string;
  organisationId: string;
  claimed: true;
  alreadyClaimed: boolean;
}

@Injectable()
export class ScanClaimService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly recommendationEngine: BasicRecommendationEngine,
  ) {}

  async claimAnonymousScan(input: ClaimScanInput): Promise<ClaimScanResult> {
    const rawToken = input.capabilityToken.trim();
    if (!rawToken || rawToken.length < 16) {
      throw new ForbiddenException('Invalid scan capability token.');
    }

    const membership = await this.prisma.organisation_members.findFirst({
      where: {
        organisation_id: input.targetOrganisationId,
        user_id: input.userId,
        organisations: { deleted_at: null },
      },
      select: { role: true },
    });

    if (!membership || membership.role === 'VIEWER') {
      throw new ForbiddenException(
        'You do not have permission to claim scans into this organisation.',
      );
    }

    const ipSecret = this.configService.get<string>(
      'IP_HASH_SECRET',
      'dev-ip-hash-secret-change-in-production',
    );
    const ipHash = hashIp(input.clientIp, ipSecret);
    const tokenHash = sha256Hex(rawToken);
    const now = new Date();

    return this.prisma.$transaction(async (tx) => {
      const scan = await tx.scans.findUnique({
        where: { id: input.scanId },
      });

      if (!scan) {
        throw new NotFoundException('Scan not found.');
      }

      // Idempotent retry if already claimed by the same user & organisation
      if (
        scan.organisation_id === input.targetOrganisationId &&
        scan.user_id === input.userId
      ) {
        return {
          scanId: scan.id,
          organisationId: input.targetOrganisationId,
          claimed: true,
          alreadyClaimed: true,
        };
      }

      // Never allow reassigning a scan already owned by another user/organisation
      if (scan.organisation_id !== null || scan.user_id !== null) {
        await tx.audit_logs.create({
          data: {
            actor_user_id: input.userId,
            actor_ip_hash: ipHash,
            action: 'scan.claim_rejected_already_owned',
            entity_type: 'scan',
            entity_id: scan.id,
          },
        });
        throw new ConflictException(
          'This scan has already been claimed by another account.',
        );
      }

      const hashMatches =
        scan.access_token_hash !== null &&
        scan.access_token_hash.length === tokenHash.length &&
        timingSafeEqual(
          Buffer.from(scan.access_token_hash),
          Buffer.from(tokenHash),
        );

      const isExpired =
        scan.expires_at !== null && scan.expires_at.getTime() <= now.getTime();
      const isRevoked = scan.access_revoked_at !== null;

      if (!hashMatches || isExpired || isRevoked) {
        await tx.audit_logs.create({
          data: {
            actor_user_id: input.userId,
            actor_ip_hash: ipHash,
            action: 'scan.claim_rejected_invalid_capability',
            entity_type: 'scan',
            entity_id: scan.id,
          },
        });
        throw new ForbiddenException(
          'Invalid, expired, or revoked scan capability.',
        );
      }

      // Atomic claim: revoke anonymous capability, clear anonymous TTL, preserve evidence/timestamps
      const claimed = await tx.scans.updateMany({
        where: {
          id: scan.id,
          organisation_id: null,
          user_id: null,
          access_token_hash: tokenHash,
          access_revoked_at: null,
        },
        data: {
          organisation_id: input.targetOrganisationId,
          user_id: input.userId,
          expires_at: null,
          access_revoked_at: now,
        },
      });

      if (claimed.count !== 1) {
        throw new ConflictException(
          'Concurrent claim detected; scan is no longer claimable.',
        );
      }

      await tx.audit_logs.create({
        data: {
          actor_user_id: input.userId,
          organisation_id: input.targetOrganisationId,
          actor_ip_hash: ipHash,
          action: 'scan.claimed',
          entity_type: 'scan',
          entity_id: scan.id,
          after: { normalizedDomain: scan.normalized_domain },
        },
      });

      return {
        scanId: scan.id,
        organisationId: input.targetOrganisationId,
        claimed: true,
        alreadyClaimed: false,
      };
    });
  }

  async listOrganisationScans(
    organisationId: string,
    userId: string,
    query: ListScanHistoryQueryDto,
  ) {
    const member = await this.prisma.organisation_members.findFirst({
      where: {
        organisation_id: organisationId,
        user_id: userId,
        organisations: { deleted_at: null },
      },
      select: { role: true },
    });

    if (!member) {
      throw new ForbiddenException('Organisation access denied.');
    }

    const where: Prisma.scansWhereInput = {
      organisation_id: organisationId,
      ...(query.domain
        ? { normalized_domain: query.domain.trim().toLowerCase() }
        : {}),
      ...(query.status ? { status: query.status } : {}),
      ...(query.grade ? { grade: query.grade } : {}),
    };

    if (query.from || query.to) {
      where.created_at = {
        ...(query.from ? { gte: new Date(query.from) } : {}),
        ...(query.to ? { lte: new Date(query.to) } : {}),
      };
    }

    const skip = (query.page - 1) * query.limit;
    const [items, total] = await Promise.all([
      this.prisma.scans.findMany({
        where,
        orderBy: { created_at: 'desc' },
        skip,
        take: query.limit,
        select: {
          id: true,
          normalized_domain: true,
          domain_id: true,
          status: true,
          score_total: true,
          score_delivery: true,
          score_security: true,
          grade: true,
          created_at: true,
          completed_at: true,
        },
      }),
      this.prisma.scans.count({ where }),
    ]);

    return {
      items: items.map((s) => ({
        scanId: s.id,
        domain: s.normalized_domain,
        domainId: s.domain_id,
        status: s.status,
        scoreTotal: s.score_total,
        scoreDelivery: s.score_delivery,
        scoreSecurity: s.score_security,
        grade: s.grade,
        createdAt: s.created_at.toISOString(),
        completedAt: s.completed_at?.toISOString() ?? null,
      })),
      total,
      page: query.page,
      limit: query.limit,
    };
  }

  async getAuthenticatedScanReport(
    scanId: string,
    userId: string,
  ): Promise<PublicScanReportView> {
    const row = await this.prisma.scans.findUnique({
      where: { id: scanId },
      include: {
        scan_results: true,
        scan_checks: { orderBy: { check_type: 'asc' } },
        findings: {
          orderBy: { created_at: 'asc' },
          include: { scan_checks: { select: { check_type: true } } },
        },
      },
    });

    if (!row || !row.organisation_id) {
      throw new NotFoundException('Claimed scan not found.');
    }

    const member = await this.prisma.organisation_members.findFirst({
      where: {
        organisation_id: row.organisation_id,
        user_id: userId,
        organisations: { deleted_at: null },
      },
      select: { role: true },
    });

    if (!member) {
      throw new ForbiddenException('You do not have access to this scan.');
    }

    const checks = row.scan_checks.map(mapPrismaScanCheckToDomain);
    const findings = row.findings.map(mapPrismaFindingToDomain);
    const summaryRaw = row.scan_results?.summary;
    const summary =
      summaryRaw && typeof summaryRaw === 'object' && !Array.isArray(summaryRaw)
        ? (summaryRaw as Record<string, unknown>)
        : null;

    const recommendations = this.recommendationEngine.generate(
      checks.map((c) => ({
        checkType: c.checkType,
        status: c.status,
        observedValue: c.observedValue,
        summary: c.summary,
        recommendationCode: c.recommendationCode,
        evidence: c.evidenceSummary,
      })),
      findings,
    );

    return PublicScanReportResponseDto.fromDomain(
      mapPrismaScanToDomain(row),
      checks,
      findings,
      recommendations,
      summary,
    );
  }

  async linkScanToManagedDomain(
    scanId: string,
    domainId: string,
    userId: string,
  ): Promise<{ scanId: string; domainId: string; linked: true }> {
    return this.prisma.$transaction(async (tx) => {
      const scan = await tx.scans.findUnique({ where: { id: scanId } });
      if (!scan || !scan.organisation_id) {
        throw new NotFoundException('Claimed scan not found.');
      }

      const member = await tx.organisation_members.findFirst({
        where: {
          organisation_id: scan.organisation_id,
          user_id: userId,
          organisations: { deleted_at: null },
        },
        select: { role: true },
      });

      if (!member || member.role === 'VIEWER') {
        throw new ForbiddenException('Insufficient permissions.');
      }

      const domain = await tx.domains.findFirst({
        where: {
          id: domainId,
          organisation_id: scan.organisation_id,
          deleted_at: null,
        },
      });

      if (!domain) {
        throw new NotFoundException(
          'Managed domain not found in this organisation.',
        );
      }

      if (domain.name.toLowerCase() !== scan.normalized_domain.toLowerCase()) {
        throw new BadRequestException(
          'Scan domain does not match the selected managed domain.',
        );
      }

      if (scan.domain_id === domain.id) {
        return { scanId: scan.id, domainId: domain.id, linked: true };
      }

      if (scan.domain_id !== null) {
        throw new ConflictException('Scan is already linked to a domain.');
      }

      await tx.scans.update({
        where: { id: scan.id },
        data: { domain_id: domain.id },
      });

      return { scanId: scan.id, domainId: domain.id, linked: true };
    });
  }
}
