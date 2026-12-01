import { Module } from '@nestjs/common';
import { OrganisationsModule } from '../organisations/organisations.module';
import { NotificationsService } from './application/notifications.service';
import { NotificationsController } from './presentation/notifications.controller';

@Module({
  imports: [OrganisationsModule],
  controllers: [NotificationsController],
  providers: [NotificationsService],
  exports: [NotificationsService],
})
export class NotificationsModule {}
