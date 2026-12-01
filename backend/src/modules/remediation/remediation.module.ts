import { Module } from '@nestjs/common';
import { StorageModule } from '../../infrastructure/storage/storage.module';
import { BasicRecommendationEngine } from './application/basic-recommendation.engine';
import { FixPackGeneratorService } from './application/fix-pack-generator.service';
import { FixWizardGeneratorService } from './application/fix-wizard-generator.service';
import { ReportHistoryService } from './application/report-history.service';

@Module({
  imports: [StorageModule],
  providers: [
    BasicRecommendationEngine,
    FixWizardGeneratorService,
    FixPackGeneratorService,
    ReportHistoryService,
  ],
  exports: [
    BasicRecommendationEngine,
    FixWizardGeneratorService,
    FixPackGeneratorService,
    ReportHistoryService,
  ],
})
export class RemediationModule {}
