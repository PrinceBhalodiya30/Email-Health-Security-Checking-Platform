import { Injectable } from '@nestjs/common';
import {
  FailedJobSummary,
  QueueHealthReport,
  QueueHealthService,
} from '../../../infrastructure/queue/queue-health.service';

export interface QueueDiagnosticsSnapshot {
  health: QueueHealthReport;
  recentFailedJobs: FailedJobSummary[];
}

@Injectable()
export class GetQueueHealthUseCase {
  constructor(private readonly queueHealthService: QueueHealthService) {}

  async execute(): Promise<QueueDiagnosticsSnapshot> {
    const [health, recentFailedJobs] = await Promise.all([
      this.queueHealthService.getHealth(),
      this.queueHealthService.getFailedJobs(10),
    ]);

    return { health, recentFailedJobs };
  }
}
