import { Injectable, Logger } from '@nestjs/common';
import {
  EmailProvider,
  SendEmailInput,
  SendEmailResult,
} from './email-provider.interface';

@Injectable()
export class UnconfiguredEmailAdapter implements EmailProvider {
  private readonly logger = new Logger(UnconfiguredEmailAdapter.name);

  sendEmail(input: SendEmailInput): Promise<SendEmailResult> {
    const recipientDomain = input.to.includes('@')
      ? input.to.split('@')[1]
      : 'unknown';

    this.logger.error(
      `Authentication email delivery is NOT_CONFIGURED in production (recipientDomain=${recipientDomain}, correlationId=${input.correlationId ?? 'none'})`,
    );

    return Promise.resolve({
      providerMessageId: 'not-configured',
      accepted: false,
      status: 'NOT_CONFIGURED',
    });
  }
}
