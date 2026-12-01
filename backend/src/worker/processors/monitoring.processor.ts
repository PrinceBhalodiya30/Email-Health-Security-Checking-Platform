import { Processor, WorkerHost } from '@nestjs/bullmq';
import { Logger } from '@nestjs/common';
import { Job, UnrecoverableError } from 'bullmq';
import {
  DEFAULT_JOB_TIMEOUT_MS,
  DEFAULT_WORKER_CONCURRENCY,
  MONITORING_JOBS,
  MONITORING_QUEUE,
} from '../../infrastructure/queue/queue.constants';
import {
  MonitoringScanTickPayload,
  RunMonitoringDomainPayload,
} from '../../infrastructure/queue/queue.types';
import { MonitoringService } from '../../modules/monitoring/application/monitoring.service';

type MonitoringQueueData =
  MonitoringScanTickPayload | RunMonitoringDomainPayload;

@Processor(MONITORING_QUEUE, {
  concurrency: DEFAULT_WORKER_CONCURRENCY,
})
export class MonitoringProcessor extends WorkerHost {
  private readonly logger = new Logger(MonitoringProcessor.name);

  constructor(private readonly monitoringService: MonitoringService) {
    super();
  }

  async process(
    job: Job<MonitoringQueueData>,
  ): Promise<{ outcome: string; queued?: number }> {
    const data = job.data as Partial<MonitoringQueueData> | undefined;
    if (!data?.correlationId || !data.idempotencyKey) {
      throw new UnrecoverableError(
        'Invalid monitoring job payload: correlationId and idempotencyKey are required',
      );
    }

    return this.withTimeout(
      this.handleJob(job),
      DEFAULT_JOB_TIMEOUT_MS,
      job.id ?? 'unknown',
    );
  }

  private async handleJob(
    job: Job<MonitoringQueueData>,
  ): Promise<{ outcome: string; queued?: number }> {
    if (job.name === MONITORING_JOBS.SCAN_TICK) {
      const payload = job.data as MonitoringScanTickPayload;
      const queued = await this.monitoringService.enqueueDueMonitoringScans(
        payload.batchSize || 25,
      );
      this.logger.log(
        `Monitoring tick queued=${queued} correlationId=${payload.correlationId}`,
      );
      return { outcome: 'tick_complete', queued };
    }

    if (job.name === MONITORING_JOBS.RUN_DOMAIN_CHECK) {
      const payload = job.data as RunMonitoringDomainPayload;
      const res = await this.monitoringService.executeMonitoringRun(
        payload.monitoringDomainId,
      );
      this.logger.log(
        `Monitoring run domain=${payload.domain} outcome=${res.outcome} correlationId=${payload.correlationId}`,
      );
      return res;
    }

    throw new UnrecoverableError(`Unknown monitoring job name: ${job.name}`);
  }

  private async withTimeout<T>(
    promise: Promise<T>,
    timeoutMs: number,
    jobId: string,
  ): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<T>((_, reject) => {
          timer = setTimeout(() => {
            reject(
              new Error(
                `Monitoring job ${jobId} timed out after ${timeoutMs}ms`,
              ),
            );
          }, timeoutMs);
        }),
      ]);
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
    }
  }
}
