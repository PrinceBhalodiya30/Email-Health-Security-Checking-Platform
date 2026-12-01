import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  CaptchaVerificationResult,
  CaptchaVerifier,
} from './captcha-verifier.interface';

@Injectable()
export class ConfigurableCaptchaVerifier implements CaptchaVerifier {
  constructor(private readonly configService: ConfigService) {}

  verify(token: string | undefined): Promise<CaptchaVerificationResult> {
    const enabled = this.configService.get<boolean>('CAPTCHA_ENABLED', false);
    if (!enabled) {
      return Promise.resolve({ passed: true });
    }

    if (!token || token.trim().length === 0) {
      return Promise.resolve({
        passed: false,
        reason: 'CAPTCHA challenge token is required',
      });
    }

    // Real provider integration (e.g., Turnstile/hCaptcha) plugs in here when CAPTCHA_ENABLED=true
    return Promise.resolve({
      passed: false,
      reason: 'CAPTCHA verification provider is not configured',
    });
  }
}
