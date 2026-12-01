import { InjectQueue } from '@nestjs/bullmq';
import { Injectable } from '@nestjs/common';
import { Queue } from 'bullmq';
import {
  DIAGNOSTICS_JOBS,
  DIAGNOSTICS_QUEUE,
} from '../../../infrastructure/queue/queue.constants';
import { DiagnosticsPingPayload } from '../../../infrastructure/queue/queue.types';
import { DiagnosticsPingRequest } from '../domain/diagnostics-job.entity';
import {
  DiagnosticsQueuePort,
  EnqueuedJobReceipt,
} from '../domain/diagnostics-queue.port';

@Injectable()
export class BullmqDiagnosticsQueueAdapter implements DiagnosticsQueuePort {
  constructor(
    @InjectQueue(DIAGNOSTICS_QUEUE)
    private readonly diagnosticsQueue: Queue<DiagnosticsPingPayload>,
  ) {}

  async enqueuePing(
    request: DiagnosticsPingRequest,
  ): Promise<EnqueuedJobReceipt> {
    const payload: DiagnosticsPingPayload = {
      message: request.message,
      correlationId: request.correlationId,
      idempotencyKey: request.idempotencyKey,
      requestedAt: request.requestedAt,
      simulateFailure: request.simulateFailure,
      permanentFailure: request.permanentFailure,
    };

    const job = await this.diagnosticsQueue.add(
      DIAGNOSTICS_JOBS.PING,
      payload,
      {
        // BullMQ deduplicates active/waiting jobs sharing the same jobId
        jobId: request.idempotencyKey,
      },
    );

    return {
      jobId: job.id ?? request.idempotencyKey,
      queueName: DIAGNOSTICS_QUEUE,
      correlationId: request.correlationId,
      idempotencyKey: request.idempotencyKey,
    };
  }
}
