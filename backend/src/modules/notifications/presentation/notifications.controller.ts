import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { AuthenticatedContext } from '../../auth/domain/auth.types';
import {
  AuthGuard,
  CurrentUser,
} from '../../auth/presentation/guards/auth.guard';
import { CsrfGuard } from '../../auth/presentation/guards/csrf.guard';
import {
  OrgMemberGuard,
  RequireOrgRole,
} from '../../organisations/presentation/guards/org-member.guard';
import { NotificationsService } from '../application/notifications.service';
import {
  ListAlertsQueryDto,
  UpdateNotificationPreferencesDto,
} from './dto/notifications.dto';

@ApiTags('notifications')
@Controller('organisations/:orgId/notifications')
@UseGuards(AuthGuard, CsrfGuard, OrgMemberGuard)
export class NotificationsController {
  constructor(private readonly notificationsService: NotificationsService) {}

  @Get('alerts')
  @ApiOperation({
    summary: 'List monitoring & security alerts for organisation',
  })
  async listAlerts(
    @Param('orgId') orgId: string,
    @Query() query: ListAlertsQueryDto,
  ) {
    return this.notificationsService.listAlerts(orgId, query);
  }

  @Get('alerts/:alertId')
  @ApiOperation({ summary: 'Get alert details' })
  async getAlert(
    @Param('orgId') orgId: string,
    @Param('alertId') alertId: string,
  ) {
    return this.notificationsService.getAlert(orgId, alertId);
  }

  @Post('alerts/:alertId/suppress')
  @RequireOrgRole('OWNER', 'ADMIN', 'MEMBER')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Acknowledge / suppress an alert' })
  async suppressAlert(
    @Param('orgId') orgId: string,
    @Param('alertId') alertId: string,
  ) {
    return this.notificationsService.suppressAlert(orgId, alertId);
  }

  @Get('preferences')
  @ApiOperation({ summary: 'Get current user notification preferences in org' })
  async getPreferences(
    @Param('orgId') orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ) {
    return this.notificationsService.getPreferences(orgId, ctx.userId);
  }

  @Patch('preferences')
  @ApiOperation({
    summary: 'Update current user notification preferences in org',
  })
  async updatePreferences(
    @Param('orgId') orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: UpdateNotificationPreferencesDto,
  ) {
    return this.notificationsService.updatePreferences(orgId, ctx.userId, dto);
  }

  @Get('delivery-logs')
  @ApiOperation({ summary: 'List notification email delivery history' })
  async listDeliveryLogs(
    @Param('orgId') orgId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ) {
    return this.notificationsService.listDeliveryLogs(orgId, ctx.userId);
  }
}
