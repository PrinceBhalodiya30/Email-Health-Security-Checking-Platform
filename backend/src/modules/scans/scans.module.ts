import { Module } from '@nestjs/common';
import { RemediationModule } from '../remediation/remediation.module';
import { ScanClaimService } from './application/scan-claim.service';
import { ScansController } from './presentation/scans.controller';

@Module({
  imports: [RemediationModule],
  controllers: [ScansController],
  providers: [ScanClaimService],
  exports: [ScanClaimService],
})
export class ScansModule {}
