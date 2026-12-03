import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  UseGuards,
} from '@nestjs/common';
import { ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import { AuthGuard } from '../../auth/presentation/guards/auth.guard';
import { CsrfGuard } from '../../auth/presentation/guards/csrf.guard';
import {
  PlatformRoleGuard,
  RequirePlatformRole,
} from '../../auth/presentation/guards/platform-role.guard';
import { EnqueueDiagnosticsPingUseCase } from '../application/enqueue-diagnostics-ping.use-case';
import {
  GetQueueHealthUseCase,
  QueueDiagnosticsSnapshot,
} from '../application/get-queue-health.use-case';
import { InvalidDiagnosticsMessageError } from '../domain/diagnostics.errors';
import { EnqueuedJobReceipt } from '../domain/diagnostics-queue.port';
import { EnqueuePingDto } from './dto/enqueue-ping.dto';

@ApiTags('diagnostics')
@Controller('diagnostics')
@UseGuards(AuthGuard, CsrfGuard, PlatformRoleGuard)
@RequirePlatformRole('ADMIN')
export class DiagnosticsController {
  constructor(
    private readonly enqueuePingUseCase: EnqueueDiagnosticsPingUseCase,
    private readonly getQueueHealthUseCase: GetQueueHealthUseCase,
  ) {}

  @Post('ping')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({ summary: 'Enqueue a sample diagnostics ping job' })
  @ApiOkResponse({ description: 'Job accepted for background processing' })
  async enqueuePing(@Body() dto: EnqueuePingDto): Promise<EnqueuedJobReceipt> {
    try {
      return await this.enqueuePingUseCase.execute({
        message: dto.message,
        idempotencyKey: dto.idempotencyKey,
        simulateFailure: dto.simulateFailure,
        permanentFailure: dto.permanentFailure,
      });
    } catch (error) {
      if (error instanceof InvalidDiagnosticsMessageError) {
        throw new BadRequestException(error.message);
      }
      throw error;
    }
  }

  @Get('queue-health')
  @ApiOperation({ summary: 'Inspect BullMQ queue health and failed jobs' })
  async getQueueHealth(): Promise<QueueDiagnosticsSnapshot> {
    return this.getQueueHealthUseCase.execute();
  }
}
