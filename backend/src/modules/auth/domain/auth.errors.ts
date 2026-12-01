export class InvalidEmailError extends Error {
  constructor(message = 'Please enter a valid email address.') {
    super(message);
    this.name = 'InvalidEmailError';
  }
}

export class AuthRateLimitError extends Error {
  constructor(
    message: string,
    readonly retryAfterSeconds: number,
  ) {
    super(message);
    this.name = 'AuthRateLimitError';
  }
}

export class AuthCaptchaRequiredError extends Error {
  constructor(message = 'CAPTCHA verification failed.') {
    super(message);
    this.name = 'AuthCaptchaRequiredError';
  }
}

export class InvalidMagicLinkError extends Error {
  constructor(message = 'Invalid, expired, or already used login token.') {
    super(message);
    this.name = 'InvalidMagicLinkError';
  }
}

export class RefreshTokenReuseError extends Error {
  constructor(
    message = 'Session invalidated due to refresh token reuse detection.',
  ) {
    super(message);
    this.name = 'RefreshTokenReuseError';
  }
}

export class EmailDeliveryNotConfiguredError extends Error {
  constructor(
    message = 'Authentication email delivery is NOT_CONFIGURED in this environment.',
  ) {
    super(message);
    this.name = 'EmailDeliveryNotConfiguredError';
  }
}

export class EmailDeliveryFailedError extends Error {
  constructor(
    message = 'Unable to deliver sign-in email right now. Please try again or continue with Google.',
  ) {
    super(message);
    this.name = 'EmailDeliveryFailedError';
  }
}

export class GoogleOAuthNotConfiguredError extends Error {
  constructor(message = 'Google OAuth is NOT_CONFIGURED in this environment.') {
    super(message);
    this.name = 'GoogleOAuthNotConfiguredError';
  }
}

export class GoogleOAuthFailedError extends Error {
  constructor(message = 'Google OAuth authentication failed.') {
    super(message);
    this.name = 'GoogleOAuthFailedError';
  }
}
