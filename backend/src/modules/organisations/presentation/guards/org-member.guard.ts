import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { PrismaService } from '../../../../infrastructure/database/prisma.service';
import { OrgRole } from '../../../auth/domain/auth.types';
import { AuthenticatedRequest } from '../../../auth/presentation/guards/auth.guard';

export const ORG_ROLES_KEY = 'org_roles';
export const RequireOrgRole = (...roles: OrgRole[]) =>
  SetMetadata(ORG_ROLES_KEY, roles);

@Injectable()
export class OrgMemberGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const authUser = req.authUser;
    if (!authUser) {
      throw new ForbiddenException('Authentication required.');
    }

    const orgId = req.params?.orgId;
    if (typeof orgId !== 'string' || orgId.trim().length === 0) {
      throw new ForbiddenException('Organisation ID is required.');
    }

    const membership = await this.prisma.organisation_members.findFirst({
      where: {
        organisation_id: orgId,
        user_id: authUser.userId,
        organisations: { deleted_at: null },
      },
      select: { role: true },
    });

    if (!membership) {
      throw new ForbiddenException(
        'You do not have access to this organisation.',
      );
    }

    const requiredRoles = this.reflector.getAllAndOverride<OrgRole[]>(
      ORG_ROLES_KEY,
      [context.getHandler(), context.getClass()],
    );

    if (requiredRoles && requiredRoles.length > 0) {
      const role = membership.role;
      if (!requiredRoles.includes(role)) {
        throw new ForbiddenException(
          'Insufficient organisation role for this operation.',
        );
      }
    }

    return true;
  }
}
