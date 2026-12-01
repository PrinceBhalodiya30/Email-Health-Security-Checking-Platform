import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { createDiagnosticsPingRequest } from '../domain/diagnostics-job.entity';
import {
  DIAGNOSTICS_QUEUE_PORT,
  DiagnosticsQueuePort,
  EnqueuedJobReceipt,
} from '../domain/diagnostics-queue.port';

export interface EnqueuePingCommand {
  message: string;
  correlationId?: string;
  idempotencyKey?: string;
  simulateFailure?: boolean;
  permanentFailure?: boolean;
}

@Injectable()
export class EnqueueDiagnosticsPingUseCase {
  constructor(
    @Inject(DIAGNOSTICS_QUEUE_PORT)
    private readonly queuePort: DiagnosticsQueuePort,
  ) {}

  async execute(command: EnqueuePingCommand): Promise<EnqueuedJobReceipt> {
    const correlationId = command.correlationId ?? randomUUID();
    const idempotencyKey = command.idempotencyKey ?? `ping-${randomUUID()}`;

    const domainRequest = createDiagnosticsPingRequest({
      message: command.message,
      correlationId,
      idempotencyKey,
      simulateFailure: command.simulateFailure,
      permanentFailure: command.permanentFailure,
    });

    return this.queuePort.enqueuePing(domainRequest);
  }
}
