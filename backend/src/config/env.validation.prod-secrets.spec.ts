import { Logger } from '@nestjs/common';
import {
  DEV_IP_HASH_SECRET_DEFAULT,
  NodeEnvironment,
  validateEnv,
} from './env.validation';

describe('Item 5: Production default secret validation', () => {
  const baseEnv = {
    API_PORT: '3000',
    DATABASE_URL: 'postgresql://user:pass@localhost:5432/email_health_platform',
    REDIS_HOST: 'localhost',
    REDIS_PORT: '6379',
  };

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('fails in production when IP_HASH_SECRET is missing', () => {
    expect(() =>
      validateEnv({ ...baseEnv, NODE_ENV: NodeEnvironment.Production }),
    ).toThrow(/IP_HASH_SECRET must be set to a non-default random value/);
  });

  it('fails in production when IP_HASH_SECRET equals the development default', () => {
    let caught: Error | undefined;
    try {
      validateEnv({
        ...baseEnv,
        NODE_ENV: NodeEnvironment.Production,
        IP_HASH_SECRET: DEV_IP_HASH_SECRET_DEFAULT,
      });
    } catch (e) {
      caught = e as Error;
    }

    expect(caught).toBeDefined();
    expect(caught?.message).toContain('IP_HASH_SECRET');
    expect(caught?.message).not.toContain(DEV_IP_HASH_SECRET_DEFAULT);
  });

  it('fails in production when IP_HASH_SECRET is shorter than 32 characters', () => {
    expect(() =>
      validateEnv({
        ...baseEnv,
        NODE_ENV: NodeEnvironment.Production,
        IP_HASH_SECRET: 'too-short-secret-value',
      }),
    ).toThrow(/IP_HASH_SECRET.*at least 32 characters/);
  });

  it('passes in production when IP_HASH_SECRET is a non-default 32+ character value', () => {
    const result = validateEnv({
      ...baseEnv,
      NODE_ENV: NodeEnvironment.Production,
      IP_HASH_SECRET: 'a'.repeat(32),
    });

    expect(result.NODE_ENV).toBe(NodeEnvironment.Production);
    expect(result.IP_HASH_SECRET).toBe('a'.repeat(32));
  });

  it('passes in development with default IP_HASH_SECRET and logs a warning naming the variable', () => {
    const warnSpy = jest
      .spyOn(Logger.prototype, 'warn')
      .mockImplementation(() => undefined);

    const result = validateEnv({
      ...baseEnv,
      NODE_ENV: NodeEnvironment.Development,
    });

    expect(result.IP_HASH_SECRET).toBe(DEV_IP_HASH_SECRET_DEFAULT);
    expect(warnSpy).toHaveBeenCalledWith(
      expect.stringContaining('IP_HASH_SECRET'),
    );
  });
});
