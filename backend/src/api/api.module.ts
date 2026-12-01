import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { APP_FILTER } from '@nestjs/core';
import { AllExceptionsFilter } from '../common/filters/all-exceptions.filter';
import { validateEnv } from '../config/env.validation';
import { HealthModule } from '../health/health.module';
import { DatabaseModule } from '../infrastructure/database/database.module';
import { DnsModule } from '../infrastructure/dns/dns.module';
import { EmailModule } from '../infrastructure/email/email.module';
import { QueueModule } from '../infrastructure/queue/queue.module';
import { RateLimitModule } from '../infrastructure/rate-limit/rate-limit.module';
import { RedisModule } from '../infrastructure/redis/redis.module';
import { SecurityModule } from '../infrastructure/security/security.module';
import { DiagnosticsExampleModule } from '../modules/diagnostics-example/diagnostics-example.module';
import { PublicScansModule } from '../modules/public-scans/public-scans.module';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      validate: validateEnv,
    }),
    DatabaseModule,
    RedisModule,
    QueueModule,
    EmailModule,
    DnsModule,
    SecurityModule,
    RateLimitModule,
    HealthModule,
    DiagnosticsExampleModule,
    PublicScansModule,
  ],
  providers: [
    {
      provide: APP_FILTER,
      useClass: AllExceptionsFilter,
    },
  ],
})
export class ApiModule {}
