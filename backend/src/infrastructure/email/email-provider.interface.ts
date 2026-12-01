export const EMAIL_PROVIDER = Symbol('EMAIL_PROVIDER');

export interface SendEmailInput {
  to: string;
  subject: string;
  textBody: string;
  htmlBody?: string;
  correlationId?: string;
}

export type EmailDeliveryStatus =
  'SENT' | 'DEV_NOOP' | 'NOT_CONFIGURED' | 'FAILED';

export interface SendEmailResult {
  providerMessageId: string;
  accepted: boolean;
  status?: EmailDeliveryStatus;
}

export interface EmailProvider {
  sendEmail(input: SendEmailInput): Promise<SendEmailResult>;
}
