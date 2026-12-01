export interface BaseJobPayload {
  correlationId: string;
  idempotencyKey: string;
  requestedAt: string;
}

export interface DiagnosticsPingPayload extends BaseJobPayload {
  message: string;
  simulateFailure?: boolean;
  permanentFailure?: boolean;
}

export interface RecurringHeartbeatPayload extends BaseJobPayload {
  source: 'worker-scheduler';
}

export interface RunPublicScanPayload extends BaseJobPayload {
  scanId: string;
  normalizedDomain: string;
}

export interface CleanupExpiredScansPayload extends BaseJobPayload {
  batchSize: number;
}
