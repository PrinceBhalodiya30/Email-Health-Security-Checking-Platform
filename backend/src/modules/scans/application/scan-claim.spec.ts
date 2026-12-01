import {
  ConflictException,
  ForbiddenException,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import { sha256Hex } from '../../auth/domain/auth.types';
import { BasicRecommendationEngine } from '../../remediation/application/basic-recommendation.engine';
import { ScanClaimService } from './scan-claim.service';

describe('Phase 8 ScanClaimService', () => {
  const validToken = 'a'.repeat(32);
  const validHash = sha256Hex(validToken);

  function buildService(
    txOverrides: Record<string, unknown>,
    orgRole = 'OWNER',
  ) {
    const auditCreate = jest.fn().mockResolvedValue({});
    const tx = {
      scans: {
        findUnique: jest.fn(),
        updateMany: jest.fn().mockResolvedValue({ count: 1 }),
        update: jest.fn(),
      },
      domains: {
        findFirst: jest.fn(),
      },
      organisation_members: {
        findFirst: jest.fn().mockResolvedValue({ role: orgRole }),
      },
      audit_logs: {
        create: auditCreate,
      },
      ...txOverrides,
    };

    const prisma = {
      organisation_members: {
        findFirst: jest
          .fn()
          .mockResolvedValue(orgRole ? { role: orgRole } : null),
      },
      scans: {
        findMany: jest.fn().mockResolvedValue([]),
        count: jest.fn().mockResolvedValue(0),
        findUnique: jest.fn().mockResolvedValue(null),
      },
      $transaction: jest.fn((fn: (t: typeof tx) => Promise<unknown>) => fn(tx)),
    } as unknown as PrismaService;

    const config = {
      get: jest.fn((_k: string, def?: unknown) => def),
    } as unknown as ConfigService;

    const service = new ScanClaimService(
      prisma,
      config,
      new BasicRecommendationEngine(),
    );
    return { service, tx, prisma, auditCreate };
  }

  it('claims a valid anonymous scan atomically and records an audit event', async () => {
    const { service, auditCreate } = buildService({
      scans: {
        findUnique: jest.fn().mockResolvedValue({
          id: 'scan-1',
          normalized_domain: 'example.com',
          organisation_id: null,
          user_id: null,
          access_token_hash: validHash,
          access_revoked_at: null,
          expires_at: new Date(Date.now() + 60_000),
        }),
        updateMany: jest.fn().mockResolvedValue({ count: 1 }),
      },
    });

    const res = await service.claimAnonymousScan({
      scanId: 'scan-1',
      capabilityToken: validToken,
      userId: 'user-1',
      targetOrganisationId: 'org-1',
      clientIp: '1.2.3.4',
    });

    expect(res).toEqual({
      scanId: 'scan-1',
      organisationId: 'org-1',
      claimed: true,
      alreadyClaimed: false,
    });
    expect(auditCreate).toHaveBeenCalledTimes(1);
  });

  it('is idempotent when the same user/org retries claiming an already-claimed scan', async () => {
    const { service } = buildService({
      scans: {
        findUnique: jest.fn().mockResolvedValue({
          id: 'scan-1',
          normalized_domain: 'example.com',
          organisation_id: 'org-1',
          user_id: 'user-1',
          access_token_hash: validHash,
          access_revoked_at: new Date(),
          expires_at: null,
        }),
      },
    });

    const res = await service.claimAnonymousScan({
      scanId: 'scan-1',
      capabilityToken: validToken,
      userId: 'user-1',
      targetOrganisationId: 'org-1',
      clientIp: '1.2.3.4',
    });

    expect(res.alreadyClaimed).toBe(true);
  });

  it('rejects invalid, expired, revoked capabilities, and scan-ID-only attempts', async () => {
    await expect(
      buildService({}).service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: 'short',
        userId: 'user-1',
        targetOrganisationId: 'org-1',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ForbiddenException);

    // Wrong token
    await expect(
      buildService({
        scans: {
          findUnique: jest.fn().mockResolvedValue({
            id: 'scan-1',
            organisation_id: null,
            user_id: null,
            access_token_hash: validHash,
            access_revoked_at: null,
            expires_at: new Date(Date.now() + 60_000),
          }),
        },
      }).service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: 'b'.repeat(32),
        userId: 'user-1',
        targetOrganisationId: 'org-1',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ForbiddenException);

    // Expired capability
    await expect(
      buildService({
        scans: {
          findUnique: jest.fn().mockResolvedValue({
            id: 'scan-1',
            organisation_id: null,
            user_id: null,
            access_token_hash: validHash,
            access_revoked_at: null,
            expires_at: new Date(Date.now() - 1000),
          }),
        },
      }).service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: validToken,
        userId: 'user-1',
        targetOrganisationId: 'org-1',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ForbiddenException);

    // Revoked capability
    await expect(
      buildService({
        scans: {
          findUnique: jest.fn().mockResolvedValue({
            id: 'scan-1',
            organisation_id: null,
            user_id: null,
            access_token_hash: validHash,
            access_revoked_at: new Date(),
            expires_at: new Date(Date.now() + 60_000),
          }),
        },
      }).service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: validToken,
        userId: 'user-1',
        targetOrganisationId: 'org-1',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ForbiddenException);
  });

  it('rejects claims by another user/org, concurrent claims, and non-members', async () => {
    // Already claimed by another org
    await expect(
      buildService({
        scans: {
          findUnique: jest.fn().mockResolvedValue({
            id: 'scan-1',
            organisation_id: 'org-other',
            user_id: 'user-other',
          }),
        },
      }).service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: validToken,
        userId: 'user-1',
        targetOrganisationId: 'org-1',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ConflictException);

    // Concurrent race (updateMany returns 0)
    await expect(
      buildService({
        scans: {
          findUnique: jest.fn().mockResolvedValue({
            id: 'scan-1',
            organisation_id: null,
            user_id: null,
            access_token_hash: validHash,
            access_revoked_at: null,
            expires_at: new Date(Date.now() + 60_000),
          }),
          updateMany: jest.fn().mockResolvedValue({ count: 0 }),
        },
      }).service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: validToken,
        userId: 'user-1',
        targetOrganisationId: 'org-1',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ConflictException);

    // Non-member or VIEWER cannot claim into org
    await expect(
      buildService({}, '').service.claimAnonymousScan({
        scanId: 'scan-1',
        capabilityToken: validToken,
        userId: 'user-1',
        targetOrganisationId: 'org-foreign',
        clientIp: '1.2.3.4',
      }),
    ).rejects.toThrow(ForbiddenException);
  });

  it('enforces tenant isolation on scan history and authenticated reports', async () => {
    const { service } = buildService({}, '');
    await expect(
      service.listOrganisationScans('org-foreign', 'user-1', {
        page: 1,
        limit: 20,
      }),
    ).rejects.toThrow(ForbiddenException);

    await expect(
      service.getAuthenticatedScanReport('missing', 'user-1'),
    ).rejects.toThrow(NotFoundException);
  });
});
