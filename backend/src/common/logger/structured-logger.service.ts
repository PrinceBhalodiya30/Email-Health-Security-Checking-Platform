import { Injectable, LoggerService, LogLevel } from '@nestjs/common';

export type ProcessType = 'api' | 'worker';

interface StructuredLogPayload {
  timestamp: string;
  level: string;
  process: ProcessType;
  context?: string;
  message: string;
  trace?: string;
}

@Injectable()
export class StructuredLoggerService implements LoggerService {
  private readonly processType: ProcessType;
  private logLevels: LogLevel[] = [
    'log',
    'error',
    'warn',
    'debug',
    'verbose',
    'fatal',
  ];

  constructor(processType: ProcessType = 'api') {
    this.processType = processType;
  }

  setLogLevels(levels: LogLevel[]): void {
    this.logLevels = levels;
  }

  log(message: unknown, context?: string): void {
    this.write('log', message, context);
  }

  error(message: unknown, trace?: string, context?: string): void {
    this.write('error', message, context, trace);
  }

  warn(message: unknown, context?: string): void {
    this.write('warn', message, context);
  }

  debug(message: unknown, context?: string): void {
    this.write('debug', message, context);
  }

  verbose(message: unknown, context?: string): void {
    this.write('verbose', message, context);
  }

  fatal(message: unknown, context?: string): void {
    this.write('fatal', message, context);
  }

  private write(
    level: LogLevel,
    message: unknown,
    context?: string,
    trace?: string,
  ): void {
    if (!this.logLevels.includes(level)) {
      return;
    }

    const payload: StructuredLogPayload = {
      timestamp: new Date().toISOString(),
      level: level.toUpperCase(),
      process: this.processType,
      context,
      message: this.formatMessage(message),
      ...(trace ? { trace } : {}),
    };

    const line = JSON.stringify(payload);
    if (level === 'error' || level === 'fatal') {
      process.stderr.write(`${line}\n`);
    } else {
      process.stdout.write(`${line}\n`);
    }
  }

  private formatMessage(message: unknown): string {
    if (typeof message === 'string') {
      return message;
    }
    if (message instanceof Error) {
      return message.message;
    }
    try {
      return JSON.stringify(message);
    } catch {
      return String(message);
    }
  }
}
