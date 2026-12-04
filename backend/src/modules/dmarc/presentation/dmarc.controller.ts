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
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { IsBoolean, IsOptional, IsString } from 'class-validator';
import { PaginationQueryDto } from '../../../common/dto/pagination-query.dto';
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
import { DmarcService } from '../application/dmarc.service';

export class IngestDmarcReportDto {
  @IsString()
  contentBase64!: string;

  @IsOptional()
  @IsBoolean()
  isGzip?: boolean;
}

@ApiTags('dmarc')
@Controller('organisations/:orgId/domains/:domainId/dmarc')
@UseGuards(AuthGuard, CsrfGuard, OrgMemberGuard)
export class DmarcController {
  constructor(private readonly dmarcService: DmarcService) {}

  @Post('ingest')
  @RequireOrgRole('OWNER', 'ADMIN', 'MEMBER')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Ingest a DMARC aggregate XML/gzip report for a verified domain',
  })
  async ingestReport(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @Param('domainId', new ParseUUIDPipe()) domainId: string,
    @CurrentUser() ctx: AuthenticatedContext,
    @Body() dto: IngestDmarcReportDto,
  ) {
    let buffer: Buffer;
    try {
      buffer = Buffer.from(dto.contentBase64, 'base64');
    } catch {
      throw new BadRequestException('Invalid base64 payload.');
    }

    return this.dmarcService.ingestReport({
      organisationId: orgId,
      domainId,
      userId: ctx.userId,
      payload: buffer,
      isGzip: Boolean(dto.isGzip),
    });
  }

  @Get('summary')
  @ApiOperation({ summary: 'Get DMARC aggregate report statistics for domain' })
  async getSummary(
    @Param('orgId', new ParseUUIDPipe()) orgId: string,
    @Param('domainId', new ParseUUIDPipe()) domainId: string,
    @Query() query: PaginationQueryDto,
  ) {
    return this.dmarcService.getSummary(orgId, domainId, {
      page: query.page,
      limit: query.limit,
    });
  }
}
