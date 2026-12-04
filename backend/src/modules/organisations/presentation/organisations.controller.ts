import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { plainToInstance } from 'class-transformer';
import { AuthenticatedContext } from '../../auth/domain/auth.types';
import {
  AuthGuard,
  CurrentUser,
} from '../../auth/presentation/guards/auth.guard';
import { CsrfGuard } from '../../auth/presentation/guards/csrf.guard';
import { OrganisationsService } from '../application/organisations.service';
import {
  AcceptInvitationDto,
  CreateInvitationDto,
  CreateOrganisationDto,
  InvitationViewDto,
  OrganisationMemberViewDto,
  OrganisationViewDto,
  UpdateMemberRoleDto,
  UpdateOrganisationDto,
} from './dto/organisations.dto';
import { OrgMemberGuard, RequireOrgRole } from './guards/org-member.guard';

@ApiTags('organisations')
@Controller('organisations')
@UseGuards(AuthGuard, CsrfGuard)
export class OrganisationsController {
  constructor(private readonly organisationsService: OrganisationsService) {}

  @Get()
  @ApiOperation({ summary: 'List organisations for current user' })
  async listMyOrganisations(
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<OrganisationViewDto[]> {
    const items = await this.organisationsService.listForUser(ctx.userId);
    return items.map((item) =>
      plainToInstance(OrganisationViewDto, item, {
        excludeExtraneousValues: true,
      }),
    );
  }

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Create a new organisation' })
  async createOrganisation(
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: CreateOrganisationDto,
  ): Promise<OrganisationViewDto> {
    const created = await this.organisationsService.createOrganisation(
      ctx.userId,
      dto.name,
    );
    return plainToInstance(OrganisationViewDto, created, {
      excludeExtraneousValues: true,
    });
  }

  @Post('invitations/accept')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Accept an organisation invitation token' })
  async acceptInvitation(
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: AcceptInvitationDto,
  ): Promise<{ organisationId: string; role: string }> {
    return this.organisationsService.acceptInvitation(
      dto.token,
      ctx.userId,
      ctx.email,
    );
  }

  @Get(':orgId')
  @UseGuards(OrgMemberGuard)
  @ApiOperation({ summary: 'Get organisation details (member required)' })
  async getOrganisation(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<OrganisationViewDto> {
    const org = await this.organisationsService.getOrganisation(
      orgId,
      ctx.userId,
    );
    return plainToInstance(OrganisationViewDto, org, {
      excludeExtraneousValues: true,
    });
  }

  @Patch(':orgId')
  @UseGuards(OrgMemberGuard)
  @RequireOrgRole('OWNER', 'ADMIN')
  @ApiOperation({ summary: 'Update organisation name (OWNER/ADMIN only)' })
  async updateOrganisation(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: UpdateOrganisationDto,
  ): Promise<{ id: string; name: string; createdAt: string }> {
    return this.organisationsService.updateOrganisation(
      orgId,
      ctx.userId,
      dto.name,
    );
  }

  @Post(':orgId/switch')
  @HttpCode(HttpStatus.OK)
  @UseGuards(OrgMemberGuard)
  @ApiOperation({ summary: 'Switch active organisation for current session' })
  async switchOrganisation(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<{ activeOrganisationId: string; role: string }> {
    return this.organisationsService.switchActiveOrganisation(
      ctx.sessionId,
      ctx.userId,
      orgId,
    );
  }

  @Get(':orgId/members')
  @UseGuards(OrgMemberGuard)
  @ApiOperation({ summary: 'List members of an organisation' })
  async listMembers(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
  ): Promise<OrganisationMemberViewDto[]> {
    const members = await this.organisationsService.listMembers(orgId);
    return members.map((m) =>
      plainToInstance(OrganisationMemberViewDto, m, {
        excludeExtraneousValues: true,
      }),
    );
  }

  @Patch(':orgId/members/:memberId')
  @UseGuards(OrgMemberGuard)
  @RequireOrgRole('OWNER')
  @ApiOperation({ summary: 'Update member role (OWNER only)' })
  async updateMemberRole(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @Param('memberId', new ParseUUIDPipe()) memberId: string,
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: UpdateMemberRoleDto,
  ): Promise<{ id: string; role: string }> {
    return this.organisationsService.updateMemberRole(
      orgId,
      memberId,
      dto.role,
      ctx.userId,
    );
  }

  @Delete(':orgId/members/:memberId')
  @UseGuards(OrgMemberGuard)
  @RequireOrgRole('OWNER', 'ADMIN')
  @ApiOperation({ summary: 'Remove member (last OWNER protected)' })
  async removeMember(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @Param('memberId', new ParseUUIDPipe()) memberId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<{ removed: true }> {
    return this.organisationsService.removeMember(orgId, memberId, ctx.userId);
  }

  @Get(':orgId/invitations')
  @UseGuards(OrgMemberGuard)
  @RequireOrgRole('OWNER', 'ADMIN')
  @ApiOperation({ summary: 'List pending invitations for an organisation' })
  async listInvitations(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
  ): Promise<InvitationViewDto[]> {
    const items = await this.organisationsService.listInvitations(orgId);
    return items.map((item) =>
      plainToInstance(InvitationViewDto, item, {
        excludeExtraneousValues: true,
      }),
    );
  }

  @Post(':orgId/invitations')
  @HttpCode(HttpStatus.CREATED)
  @UseGuards(OrgMemberGuard)
  @RequireOrgRole('OWNER', 'ADMIN')
  @ApiOperation({ summary: 'Invite a member to the organisation' })
  async createInvitation(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: CreateInvitationDto,
  ): Promise<InvitationViewDto> {
    const created = await this.organisationsService.createInvitation(
      orgId,
      ctx.userId,
      dto.email,
      dto.role,
    );
    return plainToInstance(InvitationViewDto, created, {
      excludeExtraneousValues: true,
    });
  }

  @Post(':orgId/invitations/:invitationId/revoke')
  @HttpCode(HttpStatus.OK)
  @UseGuards(OrgMemberGuard)
  @RequireOrgRole('OWNER', 'ADMIN')
  @ApiOperation({ summary: 'Revoke a pending organisation invitation' })
  async revokeInvitation(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @Param('invitationId', new ParseUUIDPipe()) invitationId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<{ revoked: true }> {
    return this.organisationsService.revokeInvitation(
      orgId,
      invitationId,
      ctx.userId,
    );
  }
}
