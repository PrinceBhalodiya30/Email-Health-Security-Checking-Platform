export const EMAIL_PROVIDER = Symbol('EMAIL_PROVIDER');

export interface SendEmailInput {
  to: string;
  subject: string;
  textBody: string;
  htmlBody?: string;
  correlationId?: string;
}

export interface SendEmailResult {
  providerMessageId: string;
  accepted: boolean;
}

export interface EmailProvider {
  sendEmail(input: SendEmailInput): Promise<SendEmailResult>;
}
