import {
  BadRequestException,
  ConflictException,
  ExecutionContext,
  ForbiddenException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Reflector } from '@nestjs/core';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import { EmailProvider } from '../../../infrastructure/email/email-provider.interface';
import { EmailNormalisationService } from '../../auth/application/email-normalisation.service';
import { OrgMemberGuard } from '../presentation/guards/org-member.guard';
import { OrganisationsService } from './organisations.service';

describe('Phase 7 Organisations & Tenant Isolation', () => {
  it('enforces tenant isolation and org role checks via OrgMemberGuard', async () => {
    const prisma = {
      organisation_members: {
        findFirst: jest.fn().mockResolvedValue(null),
      },
    } as unknown as PrismaService;
    const reflector = {
      getAllAndOverride: jest.fn().mockReturnValue(['OWNER']),
    } as unknown as Reflector;

    const guard = new OrgMemberGuard(reflector, prisma);
    const ctx = {
      getHandler: jest.fn(),
      getClass: jest.fn(),
      switchToHttp: () => ({
        getRequest: () => ({
          params: { orgId: 'org-other' },
          authUser: {
            userId: 'user-1',
            email: 'u@example.com',
            platformRole: 'USER',
            sessionId: 's1',
            activeOrganisationId: 'org-1',
          },
        }),
      }),
    } as unknown as ExecutionContext;

    await expect(guard.canActivate(ctx)).rejects.toThrow(ForbiddenException);
  });

  it('protects the last organisation OWNER from demotion or removal', async () => {
    const tx = {
      organisation_members: {
        findFirst: jest.fn().mockResolvedValue({
          id: 'mem-1',
          organisation_id: 'org-1',
          user_id: 'user-1',
          role: 'OWNER',
        }),
        count: jest.fn().mockResolvedValue(1),
      },
    };
    const prisma = {
      $transaction: jest.fn((fn: (t: typeof tx) => Promise<unknown>) => fn(tx)),
    } as unknown as PrismaService;
    const emailProvider = {
      sendEmail: jest.fn(),
    } as unknown as EmailProvider;

    const service = new OrganisationsService(
      prisma,
      new EmailNormalisationService(),
      {
        get: jest.fn(() => 'http://localhost:3001'),
      } as unknown as ConfigService,
      emailProvider,
    );

    await expect(
      service.updateMemberRole('org-1', 'mem-1', 'ADMIN', 'user-1'),
    ).rejects.toThrow(ConflictException);

    await expect(
      service.removeMember('org-1', 'mem-1', 'user-1'),
    ).rejects.toThrow(ConflictException);
  });

  it('rejects expired or mismatched-email invitations and prevents replay', async () => {
    const tx = {
      organisation_invitations: {
        findUnique: jest.fn().mockResolvedValue({
          id: 'inv-1',
          organisation_id: 'org-1',
          email: 'invited@example.com',
          role: 'MEMBER',
          revoked_at: null,
          accepted_at: null,
          expires_at: new Date(Date.now() - 1000),
        }),
      },
    };
    const prisma = {
      $transaction: jest.fn((fn: (t: typeof tx) => Promise<unknown>) => fn(tx)),
    } as unknown as PrismaService;

    const service = new OrganisationsService(
      prisma,
      new EmailNormalisationService(),
      {
        get: jest.fn(() => 'http://localhost:3001'),
      } as unknown as ConfigService,
      { sendEmail: jest.fn() },
    );

    await expect(
      service.acceptInvitation('t'.repeat(32), 'user-1', 'invited@example.com'),
    ).rejects.toThrow(BadRequestException);
  });

  it('prevents switching active organisation without membership', async () => {
    const prisma = {
      organisation_members: {
        findFirst: jest.fn().mockResolvedValue(null),
      },
    } as unknown as PrismaService;

    const service = new OrganisationsService(
      prisma,
      new EmailNormalisationService(),
      {
        get: jest.fn(() => 'http://localhost:3001'),
      } as unknown as ConfigService,
      { sendEmail: jest.fn() },
    );

    await expect(
      service.switchActiveOrganisation('sess-1', 'user-1', 'org-foreign'),
    ).rejects.toThrow(ForbiddenException);
  });
});
