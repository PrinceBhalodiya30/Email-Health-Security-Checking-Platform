import { NodeEnvironment, validateEnv } from './env.validation';

describe('validateEnv', () => {
  const validEnv = {
    NODE_ENV: 'development',
    API_PORT: '3000',
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/email_health_platform',
    REDIS_HOST: 'localhost',
    REDIS_PORT: '6379',
    REDIS_PASSWORD: '',
    CORS_ORIGINS: 'http://localhost:3001',
  };

  it('validates and coerces a valid environment configuration', () => {
    const result = validateEnv(validEnv);

    expect(result.NODE_ENV).toBe(NodeEnvironment.Development);
    expect(result.API_PORT).toBe(3000);
    expect(result.REDIS_PORT).toBe(6379);
    expect(result.DATABASE_URL).toBe(validEnv.DATABASE_URL);
  });

  it('throws a clear error when DATABASE_URL is missing', () => {
    const invalidEnv = { ...validEnv, DATABASE_URL: '' };

    expect(() => validateEnv(invalidEnv)).toThrow(
      /Environment configuration validation failed:.*DATABASE_URL/,
    );
  });

  it('throws a clear error when API_PORT is out of range', () => {
    const invalidEnv = { ...validEnv, API_PORT: '99999' };

    expect(() => validateEnv(invalidEnv)).toThrow(
      /Environment configuration validation failed:.*API_PORT/,
    );
  });

  it('throws a clear error when NODE_ENV is invalid', () => {
    const invalidEnv = { ...validEnv, NODE_ENV: 'staging' };

    expect(() => validateEnv(invalidEnv)).toThrow(
      /Environment configuration validation failed:.*NODE_ENV/,
    );
  });
});
