import { Global, Module } from '@nestjs/common';
import { EMAIL_PROVIDER } from './email-provider.interface';
import { NoopEmailAdapter } from './noop-email.adapter';

@Global()
@Module({
  providers: [
    {
      provide: EMAIL_PROVIDER,
      useClass: NoopEmailAdapter,
    },
  ],
  exports: [EMAIL_PROVIDER],
})
export class EmailModule {}
