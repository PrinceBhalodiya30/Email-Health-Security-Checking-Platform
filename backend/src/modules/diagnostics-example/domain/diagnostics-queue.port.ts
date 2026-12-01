import { DiagnosticsPingRequest } from './diagnostics-job.entity';

export const DIAGNOSTICS_QUEUE_PORT = Symbol('DIAGNOSTICS_QUEUE_PORT');

export interface EnqueuedJobReceipt {
  jobId: string;
  queueName: string;
  correlationId: string;
  idempotencyKey: string;
}

export interface DiagnosticsQueuePort {
  enqueuePing(request: DiagnosticsPingRequest): Promise<EnqueuedJobReceipt>;
}
