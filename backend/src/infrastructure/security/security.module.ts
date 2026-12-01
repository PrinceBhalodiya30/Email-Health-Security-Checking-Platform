import { Global, Module } from '@nestjs/common';
import { SafeHttpClientService } from './safe-http-client.service';
import { SsrfGuardService } from './ssrf-guard.service';

@Global()
@Module({
  providers: [SsrfGuardService, SafeHttpClientService],
  exports: [SsrfGuardService, SafeHttpClientService],
})
export class SecurityModule {}
