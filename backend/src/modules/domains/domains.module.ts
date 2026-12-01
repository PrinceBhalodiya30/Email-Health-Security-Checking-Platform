import { Module } from '@nestjs/common';
import { DomainValidatorService } from '../../common/domain/domain-validator.service';
import { RateLimitModule } from '../../infrastructure/rate-limit/rate-limit.module';
import { OrganisationsModule } from '../organisations/organisations.module';
import { DomainVerificationService } from './application/domain-verification.service';
import { DomainsService } from './application/domains.service';
import { DomainsController } from './presentation/domains.controller';

@Module({
  imports: [OrganisationsModule, RateLimitModule],
  controllers: [DomainsController],
  providers: [
    DomainValidatorService,
    DomainsService,
    DomainVerificationService,
  ],
  exports: [DomainsService, DomainVerificationService],
})
export class DomainsModule {}
