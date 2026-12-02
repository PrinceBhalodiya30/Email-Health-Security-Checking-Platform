import {
  BadRequestException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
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
        where: { deleted_at: null, is_verified: true },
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

  async listUsers(page = 1, limit = 20, search?: string) {
    const skip = (page - 1) * limit;
    const where = {
      deleted_at: null,
      ...(search?.trim()
        ? {
            OR: [
              {
                email: {
                  contains: search.trim(),
                  mode: 'insensitive' as const,
                },
              },
              {
                name: { contains: search.trim(), mode: 'insensitive' as const },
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
    const where = {
      deleted_at: null,
      ...(search?.trim()
        ? { name: { contains: search.trim(), mode: 'insensitive' as const } }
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
              organisation_members: true,
              domains: true,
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
        domainCount: o._count.domains,
        scanCount: o._count.scans,
      })),
      total,
      page,
      limit,
    };
  }

  async listScans(page = 1, limit = 20) {
    const skip = (page - 1) * limit;
    const [rows, total] = await Promise.all([
      this.prisma.scans.findMany({
        orderBy: { created_at: 'desc' },
        skip,
        take: limit,
        select: {
          id: true,
          domain_name: true,
          status: true,
          score_total: true,
          grade: true,
          is_anonymous: true,
          created_at: true,
          organisations: {
            select: { name: true },
          },
        },
      }),
      this.prisma.scans.count(),
    ]);

    return {
      items: rows.map((s) => ({
        scanId: s.id,
        domain: s.domain_name,
        status: s.status,
        scoreTotal: s.score_total,
        grade: s.grade,
        isAnonymous: s.is_anonymous,
        organisationName: s.organisations?.name ?? null,
        createdAt: s.created_at.toISOString(),
      })),
      total,
      page,
      limit,
    };
  }

  async listAuditLogs(page = 1, limit = 25) {
    const skip = (page - 1) * limit;
    const [rows, total] = await Promise.all([
      this.prisma.audit_logs.findMany({
        orderBy: { created_at: 'desc' },
        skip,
        take: limit,
        select: {
          id: true,
          action: true,
          entity_type: true,
          entity_id: true,
          organisation_id: true,
          created_at: true,
          users: {
            select: { email: true },
          },
        },
      }),
      this.prisma.audit_logs.count(),
    ]);

    return {
      items: rows.map((a) => ({
        id: a.id,
        action: a.action,
        entityType: a.entity_type,
        entityId: a.entity_id,
        organisationId: a.organisation_id,
        actorEmail: a.users?.email ?? null,
        createdAt: a.created_at.toISOString(),
      })),
      total,
      page,
      limit,
    };
  }
}
