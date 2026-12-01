import {
  classifyJobError,
  JobErrorKind,
  PermanentJobError,
  TransientJobError,
} from './queue-error.classifier';

describe('classifyJobError', () => {
  it('classifies PermanentJobError as PERMANENT', () => {
    const result = classifyJobError(new PermanentJobError('invalid domain'));
    expect(result.kind).toBe(JobErrorKind.Permanent);
    expect(result.message).toBe('invalid domain');
  });

  it('classifies TransientJobError as TRANSIENT', () => {
    const result = classifyJobError(new TransientJobError('DNS timeout'));
    expect(result.kind).toBe(JobErrorKind.Transient);
    expect(result.message).toBe('DNS timeout');
  });

  it('classifies generic Error as TRANSIENT by default', () => {
    const result = classifyJobError(new Error('network reset'));
    expect(result.kind).toBe(JobErrorKind.Transient);
    expect(result.message).toBe('network reset');
  });
});
