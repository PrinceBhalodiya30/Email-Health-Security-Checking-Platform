import {
  BadRequestException,
  Body,
  ConflictException,
  Controller,
  ForbiddenException,
  Get,
  Headers,
  HttpCode,
  HttpException,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Req,
  ServiceUnavailableException,
} from '@nestjs/common';
import {
  ApiAcceptedResponse,
  ApiHeader,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
} from '@nestjs/swagger';
import { Request } from 'express';
import { InvalidDomainError } from '../../../common/domain/domain-validator.service';
import {
  CreatePublicScanResult,
  CreatePublicScanUseCase,
} from '../application/create-public-scan.use-case';
import { GetPublicScanReportUseCase } from '../application/get-public-scan-report.use-case';
import {
  GetPublicScanStatusUseCase,
  PublicScanStatusView,
} from '../application/get-public-scan-status.use-case';
import { RevokePublicScanAccessUseCase } from '../application/revoke-public-scan-access.use-case';
import { PublicScanReportView } from '../domain/public-scan.entity';
import {
  CaptchaChallengeRequiredError,
  PublicScanQueueError,
  PublicScanRateLimitError,
  ScanAccessDeniedError,
  ScanReportNotReadyError,
} from '../domain/public-scan.errors';
import { CreatePublicScanDto } from './dto/create-public-scan.dto';

@ApiTags('public-scans')
@Controller('public/scans')
export class PublicScansController {
  constructor(
    private readonly createPublicScanUseCase: CreatePublicScanUseCase,
    private readonly getPublicScanStatusUseCase: GetPublicScanStatusUseCase,
    private readonly getPublicScanReportUseCase: GetPublicScanReportUseCase,
    private readonly revokePublicScanAccessUseCase: RevokePublicScanAccessUseCase,
  ) {}

  @Post()
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({ summary: 'Submit an anonymous public domain scan' })
  @ApiAcceptedResponse({
    description:
      'Scan created and queued. Retain accessToken securely to poll status and read the report.',
  })
  async createScan(
    @Body() dto: CreatePublicScanDto,
    @Req() request: Request,
  ): Promise<CreatePublicScanResult> {
    const clientIp = request.ip || request.socket.remoteAddress || 'unknown';

    try {
      return await this.createPublicScanUseCase.execute({
        domain: dto.domain,
        clientIp,
        captchaToken: dto.captchaToken,
      });
    } catch (error) {
      if (error instanceof InvalidDomainError) {
        throw new BadRequestException(error.message);
      }
      if (error instanceof CaptchaChallengeRequiredError) {
        throw new BadRequestException(error.message);
      }
      if (error instanceof PublicScanRateLimitError) {
        throw new HttpException(
          {
            statusCode: HttpStatus.TOO_MANY_REQUESTS,
            error: 'Too Many Requests',
            message: error.message,
            retryAfterSeconds: error.retryAfterSeconds,
          },
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }
      if (error instanceof PublicScanQueueError) {
        throw new ServiceUnavailableException(error.message);
      }
      throw error;
    }
  }

  @Get(':scanId')
  @ApiOperation({ summary: 'Get anonymous public scan status' })
  @ApiHeader({
    name: 'x-scan-token',
    required: true,
    description: 'Capability token returned when creating the public scan',
  })
  @ApiOkResponse({ description: 'Public-safe scan status' })
  async getScanStatus(
    @Param('scanId', new ParseUUIDPipe()) scanId: string,
    @Headers('x-scan-token') scanToken: string | undefined,
  ): Promise<PublicScanStatusView> {
    try {
      return await this.getPublicScanStatusUseCase.execute(scanId, scanToken);
    } catch (error) {
      if (error instanceof ScanAccessDeniedError) {
        throw new ForbiddenException(error.message);
      }
      throw error;
    }
  }

  @Get(':scanId/report')
  @ApiOperation({ summary: 'Get basic public scan report once completed' })
  @ApiHeader({
    name: 'x-scan-token',
    required: true,
    description: 'Capability token returned when creating the public scan',
  })
  @ApiOkResponse({ description: 'Basic public scan report' })
  async getScanReport(
    @Param('scanId', new ParseUUIDPipe()) scanId: string,
    @Headers('x-scan-token') scanToken: string | undefined,
  ): Promise<PublicScanReportView> {
    try {
      return await this.getPublicScanReportUseCase.execute(scanId, scanToken);
    } catch (error) {
      if (error instanceof ScanAccessDeniedError) {
        throw new ForbiddenException(error.message);
      }
      if (error instanceof ScanReportNotReadyError) {
        throw new ConflictException(error.message);
      }
      throw error;
    }
  }

  @Post(':scanId/revoke')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Revoke capability token for a public scan report' })
  @ApiHeader({
    name: 'x-scan-token',
    required: true,
    description: 'Capability token returned when creating the public scan',
  })
  @ApiOkResponse({ description: 'Public scan capability token revoked' })
  async revokeScanAccess(
    @Param('scanId', new ParseUUIDPipe()) scanId: string,
    @Headers('x-scan-token') scanToken: string | undefined,
  ): Promise<{ revoked: true }> {
    try {
      return await this.revokePublicScanAccessUseCase.execute(
        scanId,
        scanToken,
      );
    } catch (error) {
      if (error instanceof ScanAccessDeniedError) {
        throw new ForbiddenException(error.message);
      }
      throw error;
    }
  }
}
