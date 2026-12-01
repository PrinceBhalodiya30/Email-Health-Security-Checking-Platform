import { randomUUID } from 'node:crypto';
import { Injectable, Logger } from '@nestjs/common';
import {
  EmailProvider,
  SendEmailInput,
  SendEmailResult,
} from './email-provider.interface';

@Injectable()
export class NoopEmailAdapter implements EmailProvider {
  private readonly logger = new Logger(NoopEmailAdapter.name);

  sendEmail(input: SendEmailInput): Promise<SendEmailResult> {
    const domain = input.to.includes('@') ? input.to.split('@')[1] : 'unknown';
    const providerMessageId = `noop-${randomUUID()}`;

    this.logger.log(
      `Email queued via NoopEmailAdapter (recipientDomain=${domain}, correlationId=${input.correlationId ?? 'none'}, messageId=${providerMessageId})`,
    );

    return Promise.resolve({
      providerMessageId,
      accepted: true,
    });
  }
}
