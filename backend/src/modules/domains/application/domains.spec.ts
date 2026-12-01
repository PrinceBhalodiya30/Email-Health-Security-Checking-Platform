import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DomainValidatorService } from '../../../common/domain/domain-validator.service';
import { PrismaService } from '../../../infrastructure/database/prisma.service';
import {
  DnsLookupError,
  DnsResolver,
} from '../../../infrastructure/dns/dns-resolver.interface';
import { RateLimitService } from '../../../infrastructure/rate-limit/rate-limit.service';
import { sha256Hex } from '../../auth/domain/auth.types';
import {
  DomainVerificationService,
  VERIFICATION_TXT_PREFIX,
} from './domain-verification.service';
import { DomainsService } from './domains.service';

describe('Phase 8 DomainsService & DomainVerificationService', () => {
  const domainRow = {
    id: 'dom-1',
    organisation_id: 'org-1',
    name: 'mystore.com',
    verified_at: null as Date | null,
    dns_provider: null,
    mail_provider: null,
    current_score: null,
    current_grade: null,
    created_at: new Date(),
  };

  function makeVerificationService(overrides?: {
    challenges?: Array<{
      id: string;
      token_hash: string;
      verified_at: Date | null;
      expires_at: Date;
    }>;
    txtImpl?: jest.Mock;
    rateAllowed?: boolean;
    verifiedAt?: Date | null;
    updateChallengeCount?: number;
  }) {
    const tx = {
      domain_verifications: {
        updateMany: jest
          .fn()
          .mockResolvedValue({ count: overrides?.updateChallengeCount ?? 1 }),
      },
      domains: {
        update: jest
          .fn()
          .mockResolvedValue({ ...domainRow, verified_at: new Date() }),
      },
      audit_logs: { create: jest.fn().mockResolvedValue({}) },
    };

    const prisma = {
      domains: {
        findFirst: jest.fn().mockResolvedValue({
          ...domainRow,
          verified_at: overrides?.verifiedAt ?? null,
        }),
        create: jest.fn().mockResolvedValue(domainRow),
      },
      domain_verifications: {
        create: jest.fn().mockResolvedValue({
          id: 'ver-1',
          expires_at: new Date(Date.now() + 48 * 3600 * 1000),
        }),
        findMany: jest.fn().mockResolvedValue(overrides?.challenges ?? []),
      },
      audit_logs: { create: jest.fn().mockResolvedValue({}) },
      $transaction: jest.fn((fn: (t: typeof tx) => Promise<unknown>) => fn(tx)),
    } as unknown as PrismaService;

    const rateLimit = {
      consume: jest.fn().mockResolvedValue({
        allowed: overrides?.rateAllowed ?? true,
        remaining: 5,
        retryAfterSeconds: 60,
      }),
    } as unknown as RateLimitService;

    const dns = {
      resolveTxt: overrides?.txtImpl ?? jest.fn(),
    } as unknown as DnsResolver;

    const config = {
      get: jest.fn((_k: string, def?: unknown) => def),
    } as unknown as ConfigService;

    const verification = new DomainVerificationService(
      prisma,
      rateLimit,
      config,
      dns,
    );
    const domains = new DomainsService(
      prisma,
      new DomainValidatorService(),
      verification,
    );

    return { verification, domains, prisma };
  }

  it('prevents duplicate managed domains in an organisation', async () => {
    const { domains } = makeVerificationService();
    await expect(
      domains.addDomain({
        organisationId: 'org-1',
        userId: 'user-1',
        rawDomain: 'mystore.com',
      }),
    ).rejects.toThrow(ConflictException);
  });

  it('issues an unpredictable TXT challenge and verifies ownership on matching live DNS TXT', async () => {
    const { verification } = makeVerificationService();
    const challenge = await verification.issueChallenge(
      'dom-1',
      'org-1',
      'user-1',
    );
    expect(challenge.txtName).toBe('_emailhealth-verify.mystore.com');
    expect(challenge.txtValue.startsWith(VERIFICATION_TXT_PREFIX)).toBe(true);

    const rawToken = challenge.txtValue.slice(VERIFICATION_TXT_PREFIX.length);
    const { verification: verifier } = makeVerificationService({
      challenges: [
        {
          id: 'ver-1',
          token_hash: sha256Hex(rawToken),
          verified_at: null,
          expires_at: new Date(Date.now() + 60_000),
        },
      ],
      txtImpl: jest.fn().mockResolvedValue([[challenge.txtValue]]),
    });

    const result = await verifier.verifyOwnership(
      'dom-1',
      'org-1',
      'user-1',
      '1.2.3.4',
    );
    expect(result.verified).toBe(true);
    expect(result.status).toBe('VERIFIED');
  });

  it('distinguishes missing TXT, mismatch, DNS timeout, expired/replayed challenges, and rate limits', async () => {
    const challengeHash = sha256Hex('expected-token');
    const active = [
      {
        id: 'ver-1',
        token_hash: challengeHash,
        verified_at: null,
        expires_at: new Date(Date.now() + 60_000),
      },
    ];

    // Missing TXT (NXDOMAIN)
    const missing = await makeVerificationService({
      challenges: active,
      txtImpl: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'not found')),
    }).verification.verifyOwnership('dom-1', 'org-1', 'user-1', '1.2.3.4');
    expect(missing.verified).toBe(false);
    expect(missing.status).toBe('RECORD_NOT_FOUND');

    // Mismatch (e.g. token from another domain)
    const mismatch = await makeVerificationService({
      challenges: active,
      txtImpl: jest
        .fn()
        .mockResolvedValue([['emailhealth-verify=other-domain-token']]),
    }).verification.verifyOwnership('dom-1', 'org-1', 'user-1', '1.2.3.4');
    expect(mismatch.verified).toBe(false);
    expect(mismatch.status).toBe('MISMATCH');

    // DNS Timeout
    const timeout = await makeVerificationService({
      challenges: active,
      txtImpl: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('TIMEOUT', 'timed out')),
    }).verification.verifyOwnership('dom-1', 'org-1', 'user-1', '1.2.3.4');
    expect(timeout.verified).toBe(false);
    expect(timeout.status).toBe('DNS_ERROR');

    // Expired / no active challenges
    await expect(
      makeVerificationService({ challenges: [] }).verification.verifyOwnership(
        'dom-1',
        'org-1',
        'user-1',
        '1.2.3.4',
      ),
    ).rejects.toThrow(BadRequestException);

    // Challenge replay / race
    await expect(
      makeVerificationService({
        challenges: active,
        txtImpl: jest
          .fn()
          .mockResolvedValue([['emailhealth-verify=expected-token']]),
        updateChallengeCount: 0,
      }).verification.verifyOwnership('dom-1', 'org-1', 'user-1', '1.2.3.4'),
    ).rejects.toThrow(BadRequestException);

    // Rate limit
    await expect(
      makeVerificationService({
        rateAllowed: false,
      }).verification.verifyOwnership('dom-1', 'org-1', 'user-1', '1.2.3.4'),
    ).rejects.toThrow(HttpException);
  });

  it('blocks monitoring before DNS ownership verification and allows it after verification', async () => {
    const { domains: unverified } = makeVerificationService({
      verifiedAt: null,
    });
    await expect(
      unverified.checkMonitoringEligibility('dom-1', 'org-1'),
    ).rejects.toThrow(ForbiddenException);

    const { domains: verified } = makeVerificationService({
      verifiedAt: new Date(),
    });
    await expect(
      verified.checkMonitoringEligibility('dom-1', 'org-1'),
    ).resolves.toEqual({ eligible: true, domainId: 'dom-1' });
  });
});
