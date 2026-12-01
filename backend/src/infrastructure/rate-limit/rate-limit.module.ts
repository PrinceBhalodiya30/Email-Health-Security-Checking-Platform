import { Global, Module } from '@nestjs/common';
import { CAPTCHA_VERIFIER } from './captcha-verifier.interface';
import { ConfigurableCaptchaVerifier } from './configurable-captcha.verifier';
import { RateLimitService } from './rate-limit.service';

@Global()
@Module({
  providers: [
    RateLimitService,
    {
      provide: CAPTCHA_VERIFIER,
      useClass: ConfigurableCaptchaVerifier,
    },
  ],
  exports: [RateLimitService, CAPTCHA_VERIFIER],
})
export class RateLimitModule {}
