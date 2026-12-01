export class ScanAccessDeniedError extends Error {
  constructor(message = 'Invalid, expired, or revoked scan access capability') {
    super(message);
    this.name = 'ScanAccessDeniedError';
  }
}

export class PublicScanRateLimitError extends Error {
  constructor(
    message: string,
    public readonly retryAfterSeconds: number,
  ) {
    super(message);
    this.name = 'PublicScanRateLimitError';
  }
}

export class PublicScanQueueError extends Error {
  constructor(message = 'Unable to queue scan for processing') {
    super(message);
    this.name = 'PublicScanQueueError';
  }
}

export class ScanReportNotReadyError extends Error {
  constructor(public readonly currentStatus: string) {
    super(`Scan report is not ready yet (current status: ${currentStatus})`);
    this.name = 'ScanReportNotReadyError';
  }
}

export class CaptchaChallengeRequiredError extends Error {
  constructor(message = 'CAPTCHA verification failed') {
    super(message);
    this.name = 'CaptchaChallengeRequiredError';
  }
}
