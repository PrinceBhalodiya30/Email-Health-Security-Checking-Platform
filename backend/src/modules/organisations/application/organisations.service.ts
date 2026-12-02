import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Inject,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import {
  EMAIL_PROVIDER,
  EmailProvider,
} from '../../../infrastructure/email/email-provider.interface';
import { EmailNormalisationService } from '../../auth/application/email-normalisation.service';
import {
  generateOpaqueToken,
  isValidOpaqueTokenFormat,
  OrgRole,
  sha256Hex,
} from '../../auth/domain/auth.types';

@Injectable()
export class OrganisationsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly emailNormalisation: EmailNormalisationService,
    private readonly configService: ConfigService,
    @Inject(EMAIL_PROVIDER)
    private readonly emailProvider: EmailProvider,
  ) {}

  async listForUser(userId: string) {
    const memberships = await this.prisma.organisation_members.findMany({
      where: {
        user_id: userId,
        organisations: { deleted_at: null },
      },
      include: { organisations: true },
      orderBy: { created_at: 'asc' },
    });

    return memberships.map((m) => ({
      id: m.organisations.id,
      name: m.organisations.name,
      role: m.role,
      createdAt: m.organisations.created_at.toISOString(),
    }));
  }

  async createOrganisation(userId: string, rawName: string) {
    const name = rawName.trim();
    if (name.length === 0 || name.length > 200) {
      throw new BadRequestException('Organisation name must be 1–200 chars.');
    }

    return this.prisma.$transaction(async (tx) => {
      const org = await tx.organisations.create({
        data: {
          name,
          created_by_user_id: userId,
        },
      });

      await tx.organisation_members.create({
        data: {
          organisation_id: org.id,
          user_id: userId,
          role: 'OWNER',
        },
      });

      await tx.audit_logs.create({
        data: {
          actor_user_id: userId,
          organisation_id: org.id,
          action: 'organisation.created',
          entity_type: 'organisation',
          entity_id: org.id,
          after: { name: org.name },
        },
      });

      return {
        id: org.id,
        name: org.name,
        role: 'OWNER',
        createdAt: org.created_at.toISOString(),
      };
    });
  }

  async getOrganisation(orgId: string, userId: string) {
    const member = await this.prisma.organisation_members.findFirst({
      where: {
        organisation_id: orgId,
        user_id: userId,
        organisations: { deleted_at: null },
      },
      include: { organisations: true },
    });

    if (!member) {
      throw new ForbiddenException('Organisation access denied.');
    }

    return {
      id: member.organisations.id,
      name: member.organisations.name,
      role: member.role,
      createdAt: member.organisations.created_at.toISOString(),
    };
  }

  async updateOrganisation(
    orgId: string,
    actorUserId: string,
    rawName: string,
  ) {
    const name = rawName.trim();
    if (name.length === 0 || name.length > 200) {
      throw new BadRequestException('Organisation name must be 1–200 chars.');
    }

    return this.prisma.$transaction(async (tx) => {
      const existing = await tx.organisations.findFirst({
        where: { id: orgId, deleted_at: null },
      });
      if (!existing) {
        throw new NotFoundException('Organisation not found.');
      }

      const updated = await tx.organisations.update({
        where: { id: orgId },
        data: { name },
      });

      await tx.audit_logs.create({
        data: {
          actor_user_id: actorUserId,
          organisation_id: orgId,
          action: 'organisation.updated',
          entity_type: 'organisation',
          entity_id: orgId,
          before: { name: existing.name },
          after: { name: updated.name },
        },
      });

      return {
        id: updated.id,
        name: updated.name,
        createdAt: updated.created_at.toISOString(),
      };
    });
  }

  async switchActiveOrganisation(
    sessionId: string,
    userId: string,
    orgId: string,
  ): Promise<{ activeOrganisationId: string; role: string }> {
    const membership = await this.prisma.organisation_members.findFirst({
      where: {
        organisation_id: orgId,
        user_id: userId,
        organisations: { deleted_at: null },
      },
    });

    if (!membership) {
      throw new ForbiddenException(
        'Cannot switch to an organisation you do not belong to.',
      );
    }

    await this.prisma.sessions.updateMany({
      where: { id: sessionId, user_id: userId, revoked_at: null },
      data: { active_organisation_id: orgId },
    });

    return { activeOrganisationId: orgId, role: membership.role };
  }

  async listMembers(orgId: string) {
    const rows = await this.prisma.organisation_members.findMany({
      where: { organisation_id: orgId },
      include: {
        users: {
          select: { id: true, email: true, name: true, deleted_at: true },
        },
      },
      orderBy: { created_at: 'asc' },
    });

    return rows
      .filter((r) => r.users.deleted_at === null)
      .map((r) => ({
        id: r.id,
        userId: r.user_id,
        email: r.users.email,
        name: r.users.name,
        role: r.role,
        joinedAt: r.created_at.toISOString(),
      }));
  }

  async updateMemberRole(
    orgId: string,
    memberId: string,
    newRole: OrgRole,
    actorUserId: string,
  ) {
    return this.prisma.$transaction(async (tx) => {
      const target = await tx.organisation_members.findFirst({
        where: { id: memberId, organisation_id: orgId },
      });
      if (!target) {
        throw new NotFoundException('Organisation member not found.');
      }

      if (target.role === 'OWNER' && newRole !== 'OWNER') {
        const ownerCount = await tx.organisation_members.count({
          where: { organisation_id: orgId, role: 'OWNER' },
        });
        if (ownerCount <= 1) {
          throw new ConflictException(
            'Organisation must retain at least one OWNER; transfer ownership first.',
          );
        }
      }

      const updated = await tx.organisation_members.update({
        where: { id: target.id },
        data: { role: newRole },
      });

      await tx.audit_logs.create({
        data: {
          actor_user_id: actorUserId,
          organisation_id: orgId,
          action: 'organisation.member_role_updated',
          entity_type: 'organisation_member',
          entity_id: target.id,
          before: { role: target.role },
          after: { role: updated.role },
        },
      });

      return { id: updated.id, role: updated.role };
    });
  }

  async removeMember(orgId: string, memberId: string, actorUserId: string) {
    return this.prisma.$transaction(async (tx) => {
      const target = await tx.organisation_members.findFirst({
        where: { id: memberId, organisation_id: orgId },
      });
      if (!target) {
        throw new NotFoundException('Organisation member not found.');
      }

      if (target.role === 'OWNER') {
        const ownerCount = await tx.organisation_members.count({
          where: { organisation_id: orgId, role: 'OWNER' },
        });
        if (ownerCount <= 1) {
          throw new ConflictException(
            'Cannot remove the last OWNER of an organisation.',
          );
        }
      }

      await tx.organisation_members.delete({ where: { id: target.id } });

      await tx.audit_logs.create({
        data: {
          actor_user_id: actorUserId,
          organisation_id: orgId,
          action: 'organisation.member_removed',
          entity_type: 'organisation_member',
          entity_id: target.id,
          before: { userId: target.user_id, role: target.role },
        },
      });

      return { removed: true as const };
    });
  }

  async createInvitation(
    orgId: string,
    actorUserId: string,
    rawEmail: string,
    role: 'ADMIN' | 'MEMBER' | 'VIEWER',
  ) {
    const normalised = this.emailNormalisation.normalise(rawEmail);
    const rawToken = generateOpaqueToken(32);
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(Date.now() + 7 * 24 * 3600 * 1000);

    const invitation = await this.prisma.organisation_invitations.create({
      data: {
        organisation_id: orgId,
        email: normalised.email,
        role,
        token_hash: tokenHash,
        invited_by_user_id: actorUserId,
        expires_at: expiresAt,
      },
    });

    await this.prisma.audit_logs.create({
      data: {
        actor_user_id: actorUserId,
        organisation_id: orgId,
        action: 'organisation.invitation_created',
        entity_type: 'organisation_invitation',
        entity_id: invitation.id,
        after: { role: invitation.role },
      },
    });

    const appUrl = this.configService.get<string>(
      'APP_PUBLIC_URL',
      'http://localhost:3001',
    );
    await this.emailProvider.sendEmail({
      to: normalised.email,
      subject: 'You have been invited to an organisation',
      textBody: `Accept your invitation (expires in 7 days): ${appUrl.replace(/\/$/, '')}/login?invite=${encodeURIComponent(rawToken)}`,
    });

    return {
      id: invitation.id,
      organisationId: invitation.organisation_id,
      email: invitation.email,
      role: invitation.role,
      expiresAt: invitation.expires_at.toISOString(),
    };
  }

  async acceptInvitation(
    rawToken: string,
    actorUserId: string,
    actorEmail: string,
  ) {
    if (!isValidOpaqueTokenFormat(rawToken)) {
      throw new BadRequestException('Invalid invitation token.');
    }

    const tokenHash = sha256Hex(rawToken);
    const now = new Date();
    const normalisedActorEmail =
      this.emailNormalisation.normalise(actorEmail).email;

    return this.prisma.$transaction(async (tx) => {
      const inv = await tx.organisation_invitations.findUnique({
        where: { token_hash: tokenHash },
      });

      if (
        !inv ||
        inv.revoked_at !== null ||
        inv.accepted_at !== null ||
        inv.expires_at.getTime() <= now.getTime()
      ) {
        throw new BadRequestException(
          'Invitation is invalid, expired, or already used.',
        );
      }

      if (inv.email.toLowerCase() !== normalisedActorEmail.toLowerCase()) {
        throw new ForbiddenException(
          'Invitation email does not match your authenticated account.',
        );
      }

      const consumed = await tx.organisation_invitations.updateMany({
        where: {
          id: inv.id,
          accepted_at: null,
          revoked_at: null,
          expires_at: { gt: now },
        },
        data: { accepted_at: now },
      });

      if (consumed.count !== 1) {
        throw new BadRequestException('Invitation was already accepted.');
      }

      await tx.organisation_members.upsert({
        where: {
          organisation_id_user_id: {
            organisation_id: inv.organisation_id,
            user_id: actorUserId,
          },
        },
        create: {
          organisation_id: inv.organisation_id,
          user_id: actorUserId,
          role: inv.role,
        },
        update: {
          role: inv.role,
        },
      });

      await tx.audit_logs.create({
        data: {
          actor_user_id: actorUserId,
          organisation_id: inv.organisation_id,
          action: 'organisation.invitation_accepted',
          entity_type: 'organisation_invitation',
          entity_id: inv.id,
          after: { role: inv.role },
        },
      });

      return {
        organisationId: inv.organisation_id,
        role: inv.role,
      };
    });
  }

  async revokeInvitation(
    orgId: string,
    invitationId: string,
    actorUserId: string,
  ) {
    const res = await this.prisma.organisation_invitations.updateMany({
      where: {
        id: invitationId,
        organisation_id: orgId,
        accepted_at: null,
        revoked_at: null,
      },
      data: { revoked_at: new Date() },
    });

    if (res.count === 0) {
      throw new NotFoundException('Pending invitation not found.');
    }

    await this.prisma.audit_logs.create({
      data: {
        actor_user_id: actorUserId,
        organisation_id: orgId,
        action: 'organisation.invitation_revoked',
        entity_type: 'organisation_invitation',
        entity_id: invitationId,
      },
    });

    return { revoked: true as const };
  }

  async listInvitations(orgId: string) {
    const rows = await this.prisma.organisation_invitations.findMany({
      where: {
        organisation_id: orgId,
        accepted_at: null,
        revoked_at: null,
        expires_at: { gt: new Date() },
      },
      orderBy: { created_at: 'desc' },
      select: {
        id: true,
        organisation_id: true,
        email: true,
        role: true,
        expires_at: true,
      },
    });

    return rows.map((row) => ({
      id: row.id,
      organisationId: row.organisation_id,
      email: row.email,
      role: row.role,
      expiresAt: row.expires_at.toISOString(),
    }));
  }
}
