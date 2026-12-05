import { ExecutionContext, ForbiddenException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Reflector } from '@nestjs/core';
import { DnsResolver } from '../../../infrastructure/dns/dns-resolver.interface';
import { EmailProvider } from '../../../infrastructure/email/email-provider.interface';
import { CaptchaVerifier } from '../../../infrastructure/rate-limit/captcha-verifier.interface';
import { RateLimitService } from '../../../infrastructure/rate-limit/rate-limit.service';
import {
  AuthRateLimitError,
  EmailDeliveryNotConfiguredError,
  GoogleOAuthFailedError,
  GoogleOAuthNotConfiguredError,
  InvalidEmailError,
  InvalidMagicLinkError,
  RefreshTokenReuseError,
} from '../domain/auth.errors';
import {
  AuthRepositoryPort,
  CreateMagicLinkTokenInput,
} from '../domain/auth.repository.port';
import { sha256Hex } from '../domain/auth.types';
import { AuthService } from './auth.service';
import { DisposableEmailService } from './disposable-email.service';
import { EmailNormalisationService } from './email-normalisation.service';
import {
  ACCESS_COOKIE_NAME,
  CSRF_COOKIE_NAME,
} from '../presentation/guards/auth.guard';
import { CsrfGuard } from '../presentation/guards/csrf.guard';
import { PlatformRoleGuard } from '../presentation/guards/platform-role.guard';

function makeConfig(overrides: Record<string, unknown> = {}): ConfigService {
  const values: Record<string, unknown> = {
    IP_HASH_SECRET: 'test-secret',
    AUTH_MAGIC_LINK_TTL_MINUTES: 15,
    AUTH_REFRESH_TOKEN_TTL_DAYS: 30,
    APP_PUBLIC_URL: 'http://localhost:3001',
    API_PUBLIC_URL: 'http://localhost:3000',
    DISPOSABLE_EMAIL_FALLBACK_POLICY: 'ALLOW_WITH_RATE_LIMIT',
    ...overrides,
  };
  return {
    get: jest.fn((key: string, def?: unknown) =>
      key in values ? values[key] : def,
    ),
  } as unknown as ConfigService;
}

describe('Phase 7 Auth Services & Guards', () => {
  describe('EmailNormalisationService', () => {
    const svc = new EmailNormalisationService();

    it('rejects invalid emails', () => {
      expect(() => svc.normalise('')).toThrow(InvalidEmailError);
      expect(() => svc.normalise('not-an-email')).toThrow(InvalidEmailError);
      expect(() => svc.normalise('a@b')).toThrow(InvalidEmailError);
      expect(() => svc.normalise('a b@example.com')).toThrow(InvalidEmailError);
    });

    it('normalises domain, trims whitespace, and preserves plus-addressing', () => {
      expect(svc.normalise('  Name+Orders@EXAMPLE.COM  ')).toEqual({
        email: 'Name+Orders@example.com',
        localPart: 'Name+Orders',
        domain: 'example.com',
      });
    });

    it('accepts Gmail and Outlook addresses', () => {
      expect(svc.normalise('seller+shop@gmail.com').domain).toBe('gmail.com');
      expect(svc.normalise('owner@outlook.com').domain).toBe('outlook.com');
    });
  });

  describe('DisposableEmailService', () => {
    it('allows Gmail, Outlook, and unknown business domains while blocking known disposable domains & MX fingerprints', async () => {
      const dns = {
        resolveMx: jest.fn((d: string) =>
          d === 'brandnew-temp.xyz'
            ? Promise.resolve([{ priority: 10, exchange: 'mx.mailinator.com' }])
            : Promise.resolve([{ priority: 10, exchange: 'mail.shopify.com' }]),
        ),
      } as unknown as DnsResolver;
      const svc = new DisposableEmailService(makeConfig(), dns);

      expect((await svc.checkDomain('gmail.com')).isDisposable).toBe(false);
      expect((await svc.checkDomain('outlook.com')).isDisposable).toBe(false);
      expect((await svc.checkDomain('mystore-brand.com')).isDisposable).toBe(
        false,
      );

      const known = await svc.checkDomain('mailinator.com');
      expect(known.isDisposable).toBe(true);
      expect(known.reasonCode).toBe('DISPOSABLE_DOMAIN_LIST_MATCH');

      const mxHit = await svc.checkDomain('brandnew-temp.xyz');
      expect(mxHit.isDisposable).toBe(true);
      expect(mxHit.reasonCode).toBe('DISPOSABLE_MX_FINGERPRINT_MATCH');
    });

    it('applies documented fallback policy when disposable list is unavailable', async () => {
      const allowSvc = new DisposableEmailService(
        makeConfig({
          DISPOSABLE_EMAIL_FALLBACK_POLICY: 'ALLOW_WITH_RATE_LIMIT',
        }),
        undefined,
        null,
      );
      const allowRes = await allowSvc.checkDomain('anything.com');
      expect(allowRes.isDisposable).toBe(false);
      expect(allowRes.detectionStatus).toBe('LIST_UNAVAILABLE_FALLBACK');

      const blockSvc = new DisposableEmailService(
        makeConfig({ DISPOSABLE_EMAIL_FALLBACK_POLICY: 'BLOCK' }),
        undefined,
        null,
      );
      const blockRes = await blockSvc.checkDomain('anything.com');
      expect(blockRes.isDisposable).toBe(true);
      expect(blockRes.detectionStatus).toBe('LIST_UNAVAILABLE_FALLBACK');
    });
  });

  describe('AuthService', () => {
    function buildService(overrides?: {
      rateAllowed?: boolean;
      emailAccepted?: boolean;
      emailStatus?: 'SENT' | 'DEV_NOOP' | 'NOT_CONFIGURED';
      repo?: Partial<AuthRepositoryPort>;
      config?: Record<string, unknown>;
    }) {
      const createMagicLinkMock = jest
        .fn<Promise<void>, [CreateMagicLinkTokenInput]>()
        .mockResolvedValue(undefined);
      const revokeSessionMock = jest
        .fn<Promise<void>, [string, string]>()
        .mockResolvedValue(undefined);
      const sendEmailMock = jest.fn().mockResolvedValue({
        providerMessageId: 'msg-1',
        accepted: overrides?.emailAccepted ?? true,
        status: overrides?.emailStatus ?? 'DEV_NOOP',
      });

      const repo: AuthRepositoryPort = {
        findUserIdByEmail: jest.fn().mockResolvedValue(null),
        findUserProfileById: jest.fn(),
        createMagicLinkToken: createMagicLinkMock,
        consumeMagicLinkAndCreateSession: jest.fn(),
        loginWithGoogleOAuth: jest.fn(),
        rotateRefreshToken: jest.fn(),
        findActiveSessionByAccessTokenHash: jest.fn(),
        revokeSessionById: revokeSessionMock,
        recordAuditEvent: jest.fn().mockResolvedValue(undefined),
        ...overrides?.repo,
      };

      const rateLimit = {
        consume: jest.fn().mockResolvedValue({
          allowed: overrides?.rateAllowed ?? true,
          remaining: 4,
          retryAfterSeconds: 60,
        }),
      } as unknown as RateLimitService;

      const emailProvider: EmailProvider = {
        sendEmail: sendEmailMock,
      };

      const captcha: CaptchaVerifier = {
        verify: jest.fn().mockResolvedValue({ passed: true }),
      };

      const config = makeConfig(overrides?.config);
      const disposable = new DisposableEmailService(config);

      const service = new AuthService(
        new EmailNormalisationService(),
        disposable,
        rateLimit,
        config,
        captcha,
        emailProvider,
        repo,
      );

      return {
        service,
        repo,
        createMagicLinkMock,
        revokeSessionMock,
        sendEmailMock,
        rateLimit,
      };
    }

    it('hashes tokens, preserves plus-addressing, and avoids account enumeration on disposable domains', async () => {
      const { service, createMagicLinkMock, sendEmailMock } = buildService();

      const cleanRes = await service.requestMagicLink({
        email: 'owner+orders@gmail.com',
        clientIp: '1.2.3.4',
      });
      const disposableRes = await service.requestMagicLink({
        email: 'bot@mailinator.com',
        clientIp: '1.2.3.5',
      });

      expect(cleanRes).toEqual(disposableRes);
      expect(createMagicLinkMock).toHaveBeenCalledTimes(1);
      const stored = createMagicLinkMock.mock.calls[0][0];
      expect(stored.email).toBe('owner+orders@gmail.com');
      expect(stored.tokenHash).toMatch(/^[0-9a-f]{64}$/);
      expect(stored.otpHash).toMatch(/^[0-9a-f]{64}$/);
      expect(stored.purpose).toBe('LOGIN');
      expect(sendEmailMock).toHaveBeenCalledTimes(1);
    });

    it('loads the current user profile and memberships through the repository', async () => {
      const profile = {
        id: 'user-1',
        email: 'seller@example.com',
        name: 'Seller',
        companyName: null,
        role: 'USER' as const,
        defaultOrganisationId: 'org-1',
        emailVerifiedAt: new Date('2026-01-01T00:00:00.000Z'),
        lastLoginAt: null,
        memberships: [
          {
            organisationId: 'org-1',
            organisationName: 'Seller Org',
            role: 'OWNER',
          },
        ],
      };
      const findUserProfileById = jest.fn().mockResolvedValue(profile);
      const { service } = buildService({
        repo: { findUserProfileById },
      });

      await expect(service.getCurrentUserProfile('user-1')).resolves.toEqual(
        profile,
      );
      expect(findUserProfileById).toHaveBeenCalledWith('user-1');
    });

    it('enforces rate limits and surfaces NOT_CONFIGURED when production email is missing', async () => {
      const { service: limited } = buildService({ rateAllowed: false });
      await expect(
        limited.requestMagicLink({
          email: 'owner@gmail.com',
          clientIp: '1.2.3.4',
        }),
      ).rejects.toThrow(AuthRateLimitError);

      const { service: unconfigured } = buildService({
        emailAccepted: false,
        emailStatus: 'NOT_CONFIGURED',
      });
      await expect(
        unconfigured.requestMagicLink({
          email: 'owner@gmail.com',
          clientIp: '1.2.3.4',
        }),
      ).rejects.toThrow(EmailDeliveryNotConfiguredError);
    });

    it('rejects malformed tokens, expired/replayed tokens, and detects refresh token reuse', async () => {
      const { service, revokeSessionMock } = buildService({
        repo: {
          consumeMagicLinkAndCreateSession: jest
            .fn()
            .mockRejectedValue(new InvalidMagicLinkError()),
          rotateRefreshToken: jest.fn().mockResolvedValue('REUSE_DETECTED'),
        },
      });

      await expect(
        service.verifyMagicLink({
          token: 'bad',
          clientIp: '1.2.3.4',
          userAgent: null,
        }),
      ).rejects.toThrow(InvalidMagicLinkError);

      await expect(
        service.verifyMagicLink({
          token: 'a'.repeat(32),
          clientIp: '1.2.3.4',
          userAgent: null,
        }),
      ).rejects.toThrow(InvalidMagicLinkError);

      await expect(service.refreshSession('r'.repeat(32))).rejects.toThrow(
        RefreshTokenReuseError,
      );

      await service.logout('sess-1', 'user-1');
      expect(revokeSessionMock).toHaveBeenCalledWith('sess-1', 'user-1');
      expect(sha256Hex('abc')).toMatch(/^[0-9a-f]{64}$/);
    });

    it('handles Google OAuth unconfigured and invalid state rejection', async () => {
      const { service: noGoogle } = buildService();
      expect(() => noGoogle.buildGoogleOAuthAuthorizeUrl()).toThrow(
        GoogleOAuthNotConfiguredError,
      );

      const { service: withGoogle } = buildService({
        config: { GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 'csec' },
      });
      const auth = withGoogle.buildGoogleOAuthAuthorizeUrl();
      expect(auth.url).toContain('accounts.google.com');

      await expect(
        withGoogle.completeGoogleOAuth({
          code: 'code-1',
          state: 'wrong-state',
          expectedState: auth.state,
          clientIp: '1.2.3.4',
          userAgent: null,
        }),
      ).rejects.toThrow(GoogleOAuthFailedError);
    });
  });

  describe('CsrfGuard & PlatformRoleGuard', () => {
    it('blocks cookie-authenticated POST without matching X-CSRF-Token', () => {
      const guard = new CsrfGuard();
      const ctx = {
        switchToHttp: () => ({
          getRequest: () => ({
            method: 'POST',
            cookies: {
              [ACCESS_COOKIE_NAME]: 'tok',
              [CSRF_COOKIE_NAME]: 'expected',
            },
            headers: { 'x-csrf-token': 'mismatch' },
          }),
        }),
      } as unknown as ExecutionContext;

      expect(() => guard.canActivate(ctx)).toThrow(ForbiddenException);
    });

    it('keeps platform role separate from organisation role', () => {
      const reflector = {
        getAllAndOverride: jest.fn().mockReturnValue(['ADMIN']),
      } as unknown as Reflector;
      const guard = new PlatformRoleGuard(reflector);

      const ctx = {
        getHandler: jest.fn(),
        getClass: jest.fn(),
        switchToHttp: () => ({
          getRequest: () => ({
            authUser: {
              userId: 'u1',
              email: 'u1@example.com',
              platformRole: 'USER',
              sessionId: 's1',
              activeOrganisationId: 'org-1',
            },
          }),
        }),
      } as unknown as ExecutionContext;

      expect(() => guard.canActivate(ctx)).toThrow(ForbiddenException);
    });
  });
});
