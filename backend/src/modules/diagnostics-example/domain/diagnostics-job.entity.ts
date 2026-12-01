import { InvalidDiagnosticsMessageError } from './diagnostics.errors';

export interface DiagnosticsPingRequest {
  message: string;
  correlationId: string;
  idempotencyKey: string;
  simulateFailure: boolean;
  permanentFailure: boolean;
  requestedAt: string;
}

export function createDiagnosticsPingRequest(input: {
  message: string;
  correlationId: string;
  idempotencyKey: string;
  simulateFailure?: boolean;
  permanentFailure?: boolean;
}): DiagnosticsPingRequest {
  const trimmed = input.message.trim();
  if (trimmed.length === 0 || trimmed.length > 200) {
    throw new InvalidDiagnosticsMessageError(
      'Diagnostic message must be between 1 and 200 characters',
    );
  }

  return {
    message: trimmed,
    correlationId: input.correlationId,
    idempotencyKey: input.idempotencyKey,
    simulateFailure: Boolean(input.simulateFailure),
    permanentFailure: Boolean(input.permanentFailure),
    requestedAt: new Date().toISOString(),
  };
}
