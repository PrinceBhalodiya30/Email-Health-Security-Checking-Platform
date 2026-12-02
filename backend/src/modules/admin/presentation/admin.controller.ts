import {
  Body,
  Controller,
  Get,
  Param,
  Patch,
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
  PlatformRoleGuard,
  RequirePlatformRole,
} from '../../auth/presentation/guards/platform-role.guard';
import { AdminService } from '../application/admin.service';
import { AdminListQueryDto, AdminUpdateUserRoleDto } from './dto/admin.dto';

@ApiTags('admin')
@Controller('admin')
@UseGuards(AuthGuard, CsrfGuard, PlatformRoleGuard)
@RequirePlatformRole('ADMIN')
export class AdminController {
  constructor(private readonly adminService: AdminService) {}

  @Get('overview')
  @ApiOperation({ summary: 'Get platform-wide admin overview metrics' })
  getOverview() {
    return this.adminService.getOverview();
  }

  @Get('users')
  @ApiOperation({ summary: 'List platform users (ADMIN only)' })
  listUsers(@Query() query: AdminListQueryDto) {
    return this.adminService.listUsers(query.page, query.limit, query.search);
  }

  @Patch('users/:userId/role')
  @ApiOperation({ summary: 'Update a user platform role (ADMIN only)' })
  updateUserRole(
    @Param('userId') userId: string,
    @Body() dto: AdminUpdateUserRoleDto,
    @CurrentUser() ctx: AuthenticatedContext,
  ) {
    return this.adminService.updateUserRole(userId, dto.role, ctx.userId);
  }

  @Get('organisations')
  @ApiOperation({ summary: 'List platform organisations (ADMIN only)' })
  listOrganisations(@Query() query: AdminListQueryDto) {
    return this.adminService.listOrganisations(
      query.page,
      query.limit,
      query.search,
    );
  }

  @Get('scans')
  @ApiOperation({ summary: 'List recent platform scans (ADMIN only)' })
  listScans(@Query() query: AdminListQueryDto) {
    return this.adminService.listScans(query.page, query.limit);
  }

  @Get('audit-logs')
  @ApiOperation({ summary: 'List recent platform audit logs (ADMIN only)' })
  listAuditLogs(@Query() query: AdminListQueryDto) {
    return this.adminService.listAuditLogs(query.page, query.limit);
  }
}
