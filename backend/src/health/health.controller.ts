import { Controller, Get } from '@nestjs/common';
import { ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import { HealthService, HealthStatusDto } from './health.service';

@ApiTags('health')
@Controller('health')
export class HealthController {
  constructor(private readonly healthService: HealthService) {}

  @Get()
  @ApiOperation({ summary: 'Check API application health' })
  @ApiOkResponse({
    description: 'Application is healthy',
    type: HealthStatusDto,
  })
  getHealth(): HealthStatusDto {
    return this.healthService.getHealth();
  }
}
