import { ConfigModule } from '@nestjs/config';
import { Test, TestingModule } from '@nestjs/testing';
import { HealthController } from './health.controller';
import { HealthService } from './health.service';

describe('HealthController', () => {
  let healthController: HealthController;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      imports: [
        ConfigModule.forRoot({
          ignoreEnvFile: true,
          load: [() => ({ NODE_ENV: 'test' })],
        }),
      ],
      controllers: [HealthController],
      providers: [HealthService],
    }).compile();

    healthController = module.get<HealthController>(HealthController);
  });

  it('returns application health without exposing secrets', () => {
    const result = healthController.getHealth();

    expect(result.status).toBe('ok');
    expect(result.service).toBe('email-health-api');
    expect(result.environment).toBe('test');
    expect(typeof result.timestamp).toBe('string');
    expect(typeof result.uptimeSeconds).toBe('number');
    expect(JSON.stringify(result)).not.toContain('DATABASE_URL');
  });
});
