import { InjectQueue } from '@nestjs/bullmq';
import { Injectable } from '@nestjs/common';
import { Queue } from 'bullmq';
import {
  PUBLIC_SCAN_JOBS,
  PUBLIC_SCANS_QUEUE,
} from '../../../infrastructure/queue/queue.constants';
import { RunPublicScanPayload } from '../../../infrastructure/queue/queue.types';
import {
  EnqueuePublicScanInput,
  PublicScanQueuePort,
} from '../domain/public-scan-queue.port';

@Injectable()
export class BullmqPublicScanQueueAdapter implements PublicScanQueuePort {
  constructor(
    @InjectQueue(PUBLIC_SCANS_QUEUE)
    private readonly publicScansQueue: Queue<RunPublicScanPayload>,
  ) {}

  async enqueueScan(input: EnqueuePublicScanInput): Promise<void> {
    // Never include capability tokens or IP addresses in queue payloads
    const payload: RunPublicScanPayload = {
      scanId: input.scanId,
      normalizedDomain: input.normalizedDomain,
      correlationId: input.correlationId,
      idempotencyKey: `public-scan-${input.scanId}`,
      requestedAt: input.requestedAt,
    };

    await this.publicScansQueue.add(PUBLIC_SCAN_JOBS.RUN_PUBLIC_SCAN, payload, {
      jobId: payload.idempotencyKey,
    });
  }
}
