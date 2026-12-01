import { Global, Module } from '@nestjs/common';
import { RateLimitModule } from '../../infrastructure/rate-limit/rate-limit.module';
import { AuthService } from './application/auth.service';
import { DisposableEmailService } from './application/disposable-email.service';
import { EmailNormalisationService } from './application/email-normalisation.service';
import { AUTH_REPOSITORY } from './domain/auth.repository.port';
import { PrismaAuthRepository } from './infrastructure/prisma-auth.repository';
import { AuthController } from './presentation/auth.controller';
import { AuthGuard } from './presentation/guards/auth.guard';
import { CsrfGuard } from './presentation/guards/csrf.guard';
import { PlatformRoleGuard } from './presentation/guards/platform-role.guard';

@Global()
@Module({
  imports: [RateLimitModule],
  controllers: [AuthController],
  providers: [
    EmailNormalisationService,
    DisposableEmailService,
    AuthService,
    AuthGuard,
    CsrfGuard,
    PlatformRoleGuard,
    {
      provide: AUTH_REPOSITORY,
      useClass: PrismaAuthRepository,
    },
  ],
  exports: [
    AuthService,
    AuthGuard,
    CsrfGuard,
    PlatformRoleGuard,
    EmailNormalisationService,
    DisposableEmailService,
    AUTH_REPOSITORY,
  ],
})
export class AuthModule {}
