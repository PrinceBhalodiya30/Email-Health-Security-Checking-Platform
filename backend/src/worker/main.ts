import { INestApplicationContext } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { StructuredLoggerService } from '../common/logger/structured-logger.service';
import { WorkerModule } from './worker.module';

export async function createWorkerContext(): Promise<{
  app: INestApplicationContext;
  logger: StructuredLoggerService;
}> {
  const logger = new StructuredLoggerService('worker');
  const app = await NestFactory.createApplicationContext(WorkerModule, {
    bufferLogs: true,
  });

  app.useLogger(logger);
  app.enableShutdownHooks();

  return { app, logger };
}

async function bootstrap(): Promise<void> {
  const { app, logger } = await createWorkerContext();
  const configService = app.get(ConfigService);
  const nodeEnv = configService.get<string>('NODE_ENV', 'development');

  logger.log(
    `Worker application context initialized (${nodeEnv}); ready for BullMQ processors`,
    'WorkerBootstrap',
  );

  // Keep the worker process alive until BullMQ/Redis event loops are registered in later phases.
  const keepAliveTimer = setInterval(() => undefined, 60_000);

  let isShuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (isShuttingDown) {
      return;
    }
    isShuttingDown = true;
    clearInterval(keepAliveTimer);
    logger.log(
      `Received ${signal}, shutting down worker context...`,
      'WorkerBootstrap',
    );
    await app.close();
    process.exit(0);
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
}

if (require.main === module) {
  void bootstrap();
}
