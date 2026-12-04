import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Patch,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { plainToInstance } from 'class-transformer';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import { AuthenticatedContext } from '../../auth/domain/auth.types';
import {
  AuthGuard,
  CurrentUser,
} from '../../auth/presentation/guards/auth.guard';
import { CsrfGuard } from '../../auth/presentation/guards/csrf.guard';
import {
  UpdateUserProfileDto,
  UserProfileViewDto,
  UserSessionViewDto,
} from './dto/users.dto';

@ApiTags('users')
@Controller('users')
@UseGuards(AuthGuard, CsrfGuard)
export class UsersController {
  constructor(private readonly prisma: PrismaService) {}

  @Get('me')
  @ApiOperation({ summary: 'Retrieve current authenticated user profile' })
  async getMe(
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<UserProfileViewDto> {
    const user = await this.prisma.users.findFirstOrThrow({
      where: { id: ctx.userId, deleted_at: null },
    });

    return plainToInstance(
      UserProfileViewDto,
      {
        id: user.id,
        email: user.email,
        name: user.name,
        companyName: user.company_name,
        platformRole: user.role,
        defaultOrganisationId: user.default_organisation_id,
        marketingOptIn: user.marketing_opt_in,
        emailVerifiedAt: user.email_verified_at?.toISOString() ?? null,
        lastLoginAt: user.last_login_at?.toISOString() ?? null,
      },
      { excludeExtraneousValues: true },
    );
  }

  @Patch('me')
  @ApiOperation({ summary: 'Update permitted profile fields for current user' })
  async updateMe(
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: UpdateUserProfileDto,
  ): Promise<UserProfileViewDto> {
    const updated = await this.prisma.users.update({
      where: { id: ctx.userId },
      data: {
        ...(dto.name !== undefined ? { name: dto.name.trim() } : {}),
        ...(dto.companyName !== undefined
          ? { company_name: dto.companyName.trim() }
          : {}),
        ...(dto.marketingOptIn !== undefined
          ? { marketing_opt_in: dto.marketingOptIn }
          : {}),
      },
    });

    return plainToInstance(
      UserProfileViewDto,
      {
        id: updated.id,
        email: updated.email,
        name: updated.name,
        companyName: updated.company_name,
        platformRole: updated.role,
        defaultOrganisationId: updated.default_organisation_id,
        marketingOptIn: updated.marketing_opt_in,
        emailVerifiedAt: updated.email_verified_at?.toISOString() ?? null,
        lastLoginAt: updated.last_login_at?.toISOString() ?? null,
      },
      { excludeExtraneousValues: true },
    );
  }

  @Get('me/sessions')
  @ApiOperation({ summary: 'List active sessions for current user' })
  async listSessions(
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<UserSessionViewDto[]> {
    const now = new Date();
    const rows = await this.prisma.sessions.findMany({
      where: {
        user_id: ctx.userId,
        revoked_at: null,
        expires_at: { gt: now },
      },
      orderBy: { created_at: 'desc' },
    });

    return rows.map((row) =>
      plainToInstance(
        UserSessionViewDto,
        {
          id: row.id,
          userAgent: row.user_agent,
          activeOrganisationId: row.active_organisation_id,
          createdAt: row.created_at.toISOString(),
          lastSeenAt: row.last_seen_at?.toISOString() ?? null,
          expiresAt: row.expires_at.toISOString(),
          isCurrent: row.id === ctx.sessionId,
        },
        { excludeExtraneousValues: true },
      ),
    );
  }

  @Delete('me/sessions/:sessionId')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Revoke a specific session owned by current user' })
  async revokeSession(
    @CurrentUser() ctx: AuthenticatedContext,
    @Param('sessionId', new ParseUUIDPipe()) sessionId: string,
  ): Promise<{ revoked: true }> {
    const res = await this.prisma.sessions.updateMany({
      where: {
        id: sessionId,
        user_id: ctx.userId,
        revoked_at: null,
      },
      data: { revoked_at: new Date() },
    });

    if (res.count === 0) {
      throw new NotFoundException('Active session not found.');
    }

    return { revoked: true };
  }
}
