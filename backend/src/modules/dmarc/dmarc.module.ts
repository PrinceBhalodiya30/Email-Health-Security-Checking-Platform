import { Module } from '@nestjs/common';
import { DomainsModule } from '../domains/domains.module';
import { OrganisationsModule } from '../organisations/organisations.module';
import { DmarcXmlParserService } from './application/dmarc-xml-parser.service';
import { DmarcService } from './application/dmarc.service';
import { DmarcController } from './presentation/dmarc.controller';

@Module({
  imports: [OrganisationsModule, DomainsModule],
  controllers: [DmarcController],
  providers: [DmarcXmlParserService, DmarcService],
  exports: [DmarcService, DmarcXmlParserService],
})
export class DmarcModule {}
