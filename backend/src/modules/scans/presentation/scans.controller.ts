import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { Request } from 'express';
import { AuthenticatedContext } from '../../auth/domain/auth.types';
import {
  AuthGuard,
  CurrentUser,
} from '../../auth/presentation/guards/auth.guard';
import { CsrfGuard } from '../../auth/presentation/guards/csrf.guard';
import { PublicScanReportView } from '../../public-scans/domain/public-scan.entity';
import {
  ClaimScanResult,
  ScanClaimService,
} from '../application/scan-claim.service';
import {
  ClaimScanDto,
  LinkScanDomainDto,
  ListScanHistoryQueryDto,
} from './dto/scans.dto';

@ApiTags('scans')
@Controller('scans')
@UseGuards(AuthGuard, CsrfGuard)
export class ScansController {
  constructor(private readonly scanClaimService: ScanClaimService) {}

  @Post(':scanId/claim')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Claim an anonymous public scan into an authorised organisation',
  })
  async claimScan(
    @Param('scanId', new ParseUUIDPipe()) scanId: string,
    @Body() dto: ClaimScanDto,
    @CurrentUser() ctx: AuthenticatedContext,
    @Req() req: Request,
  ): Promise<ClaimScanResult> {
    const targetOrgId = dto.organisationId ?? ctx.activeOrganisationId;
    if (!targetOrgId) {
      throw new BadRequestException('Target organisationId is required.');
    }
    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';

    return this.scanClaimService.claimAnonymousScan({
      scanId,
      capabilityToken: dto.capabilityToken,
      userId: ctx.userId,
      targetOrganisationId: targetOrgId,
      clientIp,
    });
  }

  @Get()
  @ApiOperation({
    summary: 'List authenticated scan history for an organisation',
  })
  async listScanHistory(
    @Query() query: ListScanHistoryQueryDto,
    @CurrentUser() ctx: AuthenticatedContext,
  ) {
    const orgId = query.organisationId ?? ctx.activeOrganisationId;
    if (!orgId) {
      throw new BadRequestException('organisationId is required.');
    }

    return this.scanClaimService.listOrganisationScans(
      orgId,
      ctx.userId,
      query,
    );
  }

  @Get(':scanId/report')
  @ApiOperation({ summary: 'Get authenticated report for a claimed scan' })
  async getClaimedReport(
    @Param('scanId', new ParseUUIDPipe()) scanId: string,
    @CurrentUser() ctx: AuthenticatedContext,
  ): Promise<PublicScanReportView> {
    return this.scanClaimService.getAuthenticatedScanReport(scanId, ctx.userId);
  }

  @Post(':scanId/link-domain')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Explicitly link a claimed scan to a managed organisation domain',
  })
  async linkDomain(
    @Param('scanId', new ParseUUIDPipe()) scanId: string,
    @Body() dto: LinkScanDomainDto,
    @CurrentUser() ctx: AuthenticatedContext,
  ) {
    return this.scanClaimService.linkScanToManagedDomain(
      scanId,
      dto.domainId,
      ctx.userId,
    );
  }
}
