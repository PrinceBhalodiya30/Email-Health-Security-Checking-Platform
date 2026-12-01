import { Job, UnrecoverableError } from 'bullmq';
import { DIAGNOSTICS_JOBS } from '../../infrastructure/queue/queue.constants';
import { TransientJobError } from '../../infrastructure/queue/queue-error.classifier';
import { DiagnosticsPingPayload } from '../../infrastructure/queue/queue.types';
import { DiagnosticsProcessor } from './diagnostics.processor';

function makeJob(
  name: string,
  data: Partial<DiagnosticsPingPayload>,
  attemptsMade = 0,
): Job<DiagnosticsPingPayload> {
  return {
    id: 'job-1',
    name,
    data: data as DiagnosticsPingPayload,
    attemptsMade,
  } as unknown as Job<DiagnosticsPingPayload>;
}

describe('DiagnosticsProcessor', () => {
  let processor: DiagnosticsProcessor;

  beforeEach(() => {
    processor = new DiagnosticsProcessor();
  });

  it('processes a valid ping job', async () => {
    const job = makeJob(DIAGNOSTICS_JOBS.PING, {
      message: 'ok',
      correlationId: 'corr-1',
      idempotencyKey: 'idem-1',
      requestedAt: new Date().toISOString(),
    });

    const result = await processor.process(job);
    expect(result.processedAt).toBeTruthy();
  });

  it('throws TransientJobError when simulateFailure is true (allowing BullMQ retry)', async () => {
    const job = makeJob(
      DIAGNOSTICS_JOBS.PING,
      {
        message: 'retry-me',
        correlationId: 'corr-2',
        idempotencyKey: 'idem-2',
        requestedAt: new Date().toISOString(),
        simulateFailure: true,
      },
      1,
    );

    await expect(processor.process(job)).rejects.toThrow(TransientJobError);
  });

  it('throws UnrecoverableError when permanentFailure is true (skipping retries)', async () => {
    const job = makeJob(DIAGNOSTICS_JOBS.PING, {
      message: 'fail-permanently',
      correlationId: 'corr-3',
      idempotencyKey: 'idem-3',
      requestedAt: new Date().toISOString(),
      permanentFailure: true,
    });

    await expect(processor.process(job)).rejects.toThrow(UnrecoverableError);
  });

  it('throws UnrecoverableError on invalid payload without correlationId', async () => {
    const job = makeJob(DIAGNOSTICS_JOBS.PING, {
      message: 'missing-metadata',
    });

    await expect(processor.process(job)).rejects.toThrow(UnrecoverableError);
  });
});
