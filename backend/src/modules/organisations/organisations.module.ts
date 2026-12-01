import { Module } from '@nestjs/common';
import { OrganisationsService } from './application/organisations.service';
import { OrgMemberGuard } from './presentation/guards/org-member.guard';
import { OrganisationsController } from './presentation/organisations.controller';

@Module({
  controllers: [OrganisationsController],
  providers: [OrganisationsService, OrgMemberGuard],
  exports: [OrganisationsService, OrgMemberGuard],
})
export class OrganisationsModule {}
