import {
  BadRequestException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../../infrastructure/database/prisma.service';

@Injectable()
export class AdminService {
  constructor(private readonly prisma: PrismaService) {}

  async getOverview() {
    const [
      totalUsers,
      totalOrganisations,
      totalDomains,
      verifiedDomains,
      totalScans,
      activeMonitors,
      pendingAlerts,
    ] = await Promise.all([
      this.prisma.users.count({ where: { deleted_at: null } }),
      this.prisma.organisations.count({ where: { deleted_at: null } }),
      this.prisma.domains.count({ where: { deleted_at: null } }),
      this.prisma.domains.count({
        where: { deleted_at: null, verified_at: { not: null } },
      }),
      this.prisma.scans.count(),
      this.prisma.monitoring_domains.count({
        where: { active: true },
      }),
      this.prisma.alerts.count({ where: { status: 'PENDING' } }),
    ]);

    return {
      totalUsers,
      totalOrganisations,
      totalDomains,
      verifiedDomains,
      totalScans,
      activeMonitors,
      pendingAlerts,
    };
  }

  async listUsers(
    page = 1,
    limit = 20,
    search?: string,
    role?: 'USER' | 'ADMIN',
  ) {
    const skip = (page - 1) * limit;
    const where: Prisma.usersWhereInput = {
      deleted_at: null,
      ...(role ? { role } : {}),
      ...(search?.trim()
        ? {
            OR: [
              {
                email: {
                  contains: search.trim(),
                  mode: 'insensitive',
                },
              },
              {
                name: { contains: search.trim(), mode: 'insensitive' },
              },
            ],
          }
        : {}),
    };

    const [rows, total] = await Promise.all([
      this.prisma.users.findMany({
        where,
        orderBy: { created_at: 'desc' },
        skip,
        take: limit,
        select: {
          id: true,
          email: true,
          name: true,
          company_name: true,
          role: true,
          email_verified_at: true,
          last_login_at: true,
          created_at: true,
          _count: {
            select: { organisation_members: true },
          },
        },
      }),
      this.prisma.users.count({ where }),
    ]);

    return {
      items: rows.map((u) => ({
        id: u.id,
        email: u.email,
        name: u.name,
        companyName: u.company_name,
        role: u.role,
        emailVerifiedAt: u.email_verified_at?.toISOString() ?? null,
        lastLoginAt: u.last_login_at?.toISOString() ?? null,
        createdAt: u.created_at.toISOString(),
        organisationCount: u._count.organisation_members,
      })),
      total,
      page,
      limit,
    };
  }

  async updateUserRole(
    targetUserId: string,
    role: 'USER' | 'ADMIN',
    actorUserId: string,
  ) {
    if (targetUserId === actorUserId && role !== 'ADMIN') {
      throw new BadRequestException(
        'You cannot demote your own admin account.',
      );
    }

    const existing = await this.prisma.users.findFirst({
      where: { id: targetUserId, deleted_at: null },
      select: { id: true, role: true },
    });
    if (!existing) {
      throw new NotFoundException('User not found.');
    }

    const updated = await this.prisma.$transaction(async (tx) => {
      const row = await tx.users.update({
        where: { id: targetUserId },
        data: { role },
        select: { id: true, email: true, role: true },
      });

      await tx.audit_logs.create({
        data: {
          actor_user_id: actorUserId,
          action: 'admin.user_role_updated',
          entity_type: 'user',
          entity_id: targetUserId,
          before: { role: existing.role },
          after: { role },
        },
      });

      return row;
    });

    return updated;
  }

  async listOrganisations(page = 1, limit = 20, search?: string) {
    const skip = (page - 1) * limit;
    const now = new Date();
    const where: Prisma.organisationsWhereInput = {
      deleted_at: null,
      ...(search?.trim()
        ? { name: { contains: search.trim(), mode: 'insensitive' } }
        : {}),
    };

    const [rows, total] = await Promise.all([
      this.prisma.organisations.findMany({
        where,
        orderBy: { created_at: 'desc' },
        skip,
        take: limit,
        select: {
          id: true,
          name: true,
          created_at: true,
          _count: {
            select: {
              organisation_members: {
                where: { users: { deleted_at: null } },
              },
              organisation_invitations: {
                where: {
                  accepted_at: null,
                  revoked_at: null,
                  expires_at: { gt: now },
                },
              },
              domains: {
                where: { deleted_at: null },
              },
              scans: true,
            },
          },
        },
      }),
      this.prisma.organisations.count({ where }),
    ]);

    return {
      items: rows.map((o) => ({
        id: o.id,
        name: o.name,
        createdAt: o.created_at.toISOString(),
        memberCount: o._count.organisation_members,
        pendingInviteCount: o._count.organisation_invitations,
        domainCount: o._count.domains,
        scanCount: o._count.scans,
      })),
      total,
      page,
      limit,
    };
  }

  async getOrganisationDetail(organisationId: string) {
    const now = new Date();
    const org = await this.prisma.organisations.findFirst({
      where: { id: organisationId, deleted_at: null },
      select: {
        id: true,
        name: true,
        created_at: true,
        organisation_members: {
          where: { users: { deleted_at: null } },
          orderBy: { created_at: 'asc' },
          select: {
            id: true,
            role: true,
            created_at: true,
            users: {
              select: { id: true, email: true, name: true },
            },
          },
        },
        organisation_invitations: {
          where: {
            accepted_at: null,
            revoked_at: null,
            expires_at: { gt: now },
          },
          orderBy: { created_at: 'desc' },
          select: {
            id: true,
            email: true,
            role: true,
            expires_at: true,
          },
        },
        domains: {
          where: { deleted_at: null },
          orderBy: { created_at: 'desc' },
          select: {
            id: true,
            name: true,
            verified_at: true,
            current_score: true,
            current_grade: true,
          },
        },
      },
    });

    if (!org) {
      throw new NotFoundException('Organisation not found.');
    }

    return {
      id: org.id,
      name: org.name,
      createdAt: org.created_at.toISOString(),
      members: org.organisation_members.map((m) => ({
        id: m.id,
        userId: m.users.id,
        email: m.users.email,
        name: m.users.name,
        role: m.role,
        joinedAt: m.created_at.toISOString(),
      })),
      pendingInvites: org.organisation_invitations.map((inv) => ({
        id: inv.id,
        email: inv.email,
        role: inv.role,
        expiresAt: inv.expires_at.toISOString(),
      })),
      domains: org.domains.map((d) => ({
        id: d.id,
        name: d.name,
        verifiedAt: d.verified_at?.toISOString() ?? null,
        currentScore: d.current_score,
        currentGrade: d.current_grade,
      })),
    };
  }

  async listScans(
    page = 1,
    limit = 20,
    search?: string,
    status?: 'QUEUED' | 'RUNNING' | 'COMPLETE' | 'PARTIAL' | 'FAILED',
    scope?: 'anonymous' | 'organisation',
  ) {
    const skip = (page - 1) * limit;
    const where: Prisma.scansWhereInput = {
      ...(search?.trim()
        ? {
            normalized_domain: {
              contains: search.trim(),
              mode: 'insensitive',
            },
          }
        : {}),
      ...(status ? { status } : {}),
      ...(scope === 'anonymous'
        ? { organisation_id: null }
        : scope === 'organisation'
          ? { organisation_id: { not: null } }
          : {}),
    };

    const [rows, total] = await Promise.all([
      this.prisma.scans.findMany({
        where,
        orderBy: { created_at: 'desc' },
        skip,
        take: limit,
        select: {
          id: true,
          normalized_domain: true,
          status: true,
          score_total: true,
          grade: true,
          organisation_id: true,
          failure_reason: true,
          created_at: true,
          organisations: {
            select: { name: true },
          },
        },
      }),
      this.prisma.scans.count({ where }),
    ]);

    return {
      items: rows.map((s) => ({
        scanId: s.id,
        domain: s.normalized_domain,
        status: s.status,
        scoreTotal: s.score_total,
        grade: s.grade,
        isAnonymous: s.organisation_id === null,
        organisationName: s.organisations?.name ?? null,
        failureReason: s.failure_reason,
        createdAt: s.created_at.toISOString(),
      })),
      total,
      page,
      limit,
    };
  }

  async listAuditLogs(
    page = 1,
    limit = 25,
    search?: string,
    action?: string,
    entityType?: string,
  ) {
    const skip = (page - 1) * limit;
    const trimmedSearch = search?.trim();
    const where: Prisma.audit_logsWhereInput = {
      ...(action?.trim() ? { action: action.trim() } : {}),
      ...(entityType?.trim() ? { entity_type: entityType.trim() } : {}),
      ...(trimmedSearch
        ? {
            users: {
              email: {
                contains: trimmedSearch,
                mode: 'insensitive',
              },
            },
          }
        : {}),
    };

    const [rows, total, distinctActions, distinctEntities] = await Promise.all([
      this.prisma.audit_logs.findMany({
        where,
        orderBy: { created_at: 'desc' },
        skip,
        take: limit,
        select: {
          id: true,
          action: true,
          entity_type: true,
          entity_id: true,
          organisation_id: true,
          before: true,
          after: true,
          created_at: true,
          users: {
            select: { email: true },
          },
        },
      }),
      this.prisma.audit_logs.count({ where }),
      this.prisma.audit_logs.findMany({
        distinct: ['action'],
        select: { action: true },
        orderBy: { action: 'asc' },
      }),
      this.prisma.audit_logs.findMany({
        distinct: ['entity_type'],
        select: { entity_type: true },
        orderBy: { entity_type: 'asc' },
      }),
    ]);

    return {
      items: rows.map((a) => ({
        id: a.id,
        action: a.action,
        entityType: a.entity_type,
        entityId: a.entity_id,
        organisationId: a.organisation_id,
        before: a.before,
        after: a.after,
        actorEmail: a.users?.email ?? null,
        createdAt: a.created_at.toISOString(),
      })),
      availableActions: distinctActions.map((d) => d.action),
      availableEntityTypes: distinctEntities.map((d) => d.entity_type),
      total,
      page,
      limit,
    };
  }
}
