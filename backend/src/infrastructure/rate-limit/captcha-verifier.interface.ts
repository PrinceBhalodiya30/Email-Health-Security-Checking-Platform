export const CAPTCHA_VERIFIER = Symbol('CAPTCHA_VERIFIER');

export interface CaptchaVerificationResult {
  passed: boolean;
  reason?: string;
}

export interface CaptchaVerifier {
  verify(
    token: string | undefined,
    clientIp: string,
  ): Promise<CaptchaVerificationResult>;
}
