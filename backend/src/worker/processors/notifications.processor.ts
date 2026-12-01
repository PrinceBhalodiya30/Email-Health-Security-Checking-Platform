import { Processor, WorkerHost } from '@nestjs/bullmq';
import { Inject, Logger } from '@nestjs/common';
import { Job, UnrecoverableError } from 'bullmq';
import { PrismaService } from '../../infrastructure/database/prisma.service';
import {
  EMAIL_PROVIDER,
  EmailProvider,
} from '../../infrastructure/email/email-provider.interface';
import {
  DEFAULT_WORKER_CONCURRENCY,
  NOTIFICATION_JOBS,
  NOTIFICATIONS_QUEUE,
} from '../../infrastructure/queue/queue.constants';
import { SendAlertEmailPayload } from '../../infrastructure/queue/queue.types';

@Processor(NOTIFICATIONS_QUEUE, {
  concurrency: DEFAULT_WORKER_CONCURRENCY,
})
export class NotificationsProcessor extends WorkerHost {
  private readonly logger = new Logger(NotificationsProcessor.name);

  constructor(
    private readonly prisma: PrismaService,
    @Inject(EMAIL_PROVIDER)
    private readonly emailProvider: EmailProvider,
  ) {
    super();
  }

  async process(job: Job<SendAlertEmailPayload>): Promise<{ outcome: string }> {
    if (job.name !== NOTIFICATION_JOBS.SEND_ALERT_EMAIL) {
      throw new UnrecoverableError(`Unknown notification job: ${job.name}`);
    }

    const {
      notificationLogId,
      alertId,
      email,
      subject,
      textBody,
      correlationId,
    } = job.data;

    if (!notificationLogId || !email || !subject) {
      throw new UnrecoverableError('Invalid notification job payload');
    }

    const existing = await this.prisma.notification_logs.findUnique({
      where: { id: notificationLogId },
    });
    if (
      !existing ||
      existing.status === 'SENT' ||
      existing.status === 'DELIVERED'
    ) {
      return { outcome: 'skipped_already_sent' };
    }

    const delivery = await this.emailProvider.sendEmail({
      to: email,
      subject,
      textBody,
      correlationId,
    });

    if (!delivery.accepted || delivery.status === 'NOT_CONFIGURED') {
      const errMsg =
        delivery.status === 'NOT_CONFIGURED'
          ? 'Email provider is NOT_CONFIGURED'
          : 'Email delivery failed';
      await this.prisma.notification_logs.update({
        where: { id: notificationLogId },
        data: {
          status: 'FAILED',
          error: errMsg,
        },
      });
      await this.prisma.alerts.updateMany({
        where: { id: alertId, status: 'PENDING' },
        data: { status: 'FAILED' },
      });
      this.logger.warn(
        `Notification log=${notificationLogId} failed: ${errMsg}`,
      );
      return { outcome: 'failed' };
    }

    const now = new Date();
    await this.prisma.notification_logs.update({
      where: { id: notificationLogId },
      data: {
        status: 'SENT',
        provider_message_id: delivery.providerMessageId,
        sent_at: now,
        error: null,
      },
    });
    await this.prisma.alerts.updateMany({
      where: { id: alertId, status: 'PENDING' },
      data: { status: 'SENT', sent_at: now },
    });

    return { outcome: 'sent' };
  }
}
