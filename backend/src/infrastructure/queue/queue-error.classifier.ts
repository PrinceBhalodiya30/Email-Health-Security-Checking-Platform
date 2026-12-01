export enum JobErrorKind {
  Transient = 'TRANSIENT',
  Permanent = 'PERMANENT',
}

export class PermanentJobError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PermanentJobError';
  }
}

export class TransientJobError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TransientJobError';
  }
}

export function classifyJobError(error: unknown): {
  kind: JobErrorKind;
  message: string;
} {
  if (error instanceof PermanentJobError) {
    return { kind: JobErrorKind.Permanent, message: error.message };
  }

  if (error instanceof TransientJobError) {
    return { kind: JobErrorKind.Transient, message: error.message };
  }

  if (error instanceof Error) {
    return { kind: JobErrorKind.Transient, message: error.message };
  }

  return {
    kind: JobErrorKind.Transient,
    message: 'Unknown non-Error exception during job processing',
  };
}
