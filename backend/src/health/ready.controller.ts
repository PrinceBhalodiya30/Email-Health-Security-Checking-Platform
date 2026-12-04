import { Controller, Get, HttpStatus, Res } from '@nestjs/common';
import {
  ApiOkResponse,
  ApiOperation,
  ApiServiceUnavailableResponse,
  ApiTags,
} from '@nestjs/swagger';
import { Response } from 'express';
import { HealthService, ReadinessStatusDto } from './health.service';

@ApiTags('health')
@Controller('ready')
export class ReadyController {
  constructor(private readonly healthService: HealthService) {}

  @Get()
  @ApiOperation({
    summary: 'Check API readiness (PostgreSQL and Redis connectivity)',
  })
  @ApiOkResponse({
    description: 'Database and Redis are reachable',
    type: ReadinessStatusDto,
  })
  @ApiServiceUnavailableResponse({
    description: 'One or more backing dependencies are unavailable',
    type: ReadinessStatusDto,
  })
  async getReadiness(
    @Res({ passthrough: true }) res: Response,
  ): Promise<ReadinessStatusDto> {
    const readiness = await this.healthService.getReadiness();
    if (readiness.status !== 'ok') {
      res.status(HttpStatus.SERVICE_UNAVAILABLE);
    }
    return readiness;
  }
}
