export class InvalidDiagnosticsMessageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidDiagnosticsMessageError';
  }
}
