import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  DomainValidatorService,
  HOSTED_ADDRESS_ERROR_MESSAGE,
} from '../../../common/domain/domain-validator.service';
import { resolveDomainInput } from '../../../common/domain/registrable-domain';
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
  it('resolves registrable names and identifies private hosted suffixes', () => {
    expect(resolveDomainInput('www.shop.x.co.uk')).toEqual({
      registrable: 'x.co.uk',
      entered: 'www.shop.x.co.uk',
      wasReduced: true,
      isHostedAddress: false,
    });
    expect(resolveDomainInput('shop.myshopify.com')).toEqual({
      registrable: 'myshopify.com',
      entered: 'shop.myshopify.com',
      wasReduced: true,
      isHostedAddress: true,
    });
  });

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
    domainName?: string;
    domainExists?: boolean;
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
    const configuredDomain = {
      ...domainRow,
      name: overrides?.domainName ?? domainRow.name,
    };
    const lookupDomain = {
      ...configuredDomain,
      verified_at: overrides?.verifiedAt ?? null,
    };
    const findDomain = jest
      .fn()
      .mockResolvedValue(
        overrides?.domainExists === false ? null : lookupDomain,
      );
    const createDomain = jest.fn().mockResolvedValue(configuredDomain);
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
        findFirst: findDomain,
        create: createDomain,
        update: jest.fn().mockResolvedValue({
          ...configuredDomain,
          verified_at: new Date(),
        }),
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

    const resolveTxt = overrides?.txtImpl ?? jest.fn();
    const dns = { resolveTxt } as unknown as DnsResolver;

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

    return {
      verification,
      domains,
      prisma,
      findDomain,
      createDomain,
      resolveTxt,
    };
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

  it('stores www.x.co.uk as x.co.uk and returns the entered domain', async () => {
    const { domains, createDomain } = makeVerificationService({
      domainExists: false,
      domainName: 'x.co.uk',
    });

    const added = await domains.addDomain({
      organisationId: 'org-1',
      userId: 'user-1',
      rawDomain: 'www.x.co.uk',
    });

    expect(createDomain).toHaveBeenCalledWith({
      data: {
        organisation_id: 'org-1',
        user_id: 'user-1',
        name: 'x.co.uk',
        dns_provider: null,
        mail_provider: null,
      },
    });
    expect(added.name).toBe('x.co.uk');
    expect(added.enteredDomain).toBe('www.x.co.uk');
  });

  it('reduces deep .co.uk names and leaves an already-registrable name unchanged', async () => {
    const deep = makeVerificationService({
      domainExists: false,
      domainName: 'x.co.uk',
    });
    const deepResult = await deep.domains.addDomain({
      organisationId: 'org-1',
      userId: 'user-1',
      rawDomain: 'www.shop.x.co.uk',
    });
    expect(deepResult.name).toBe('x.co.uk');
    expect(deepResult.enteredDomain).toBe('www.shop.x.co.uk');

    const root = makeVerificationService({
      domainExists: false,
      domainName: 'x.co.uk',
    });
    const rootResult = await root.domains.addDomain({
      organisationId: 'org-1',
      userId: 'user-1',
      rawDomain: 'x.co.uk',
    });
    expect(rootResult.name).toBe('x.co.uk');
    expect(rootResult.enteredDomain).toBe('x.co.uk');
  });

  it('rejects hosted private-suffix addresses without querying or storing them', async () => {
    const { domains, findDomain, createDomain } = makeVerificationService({
      domainExists: false,
    });

    await expect(
      domains.addDomain({
        organisationId: 'org-1',
        userId: 'user-1',
        rawDomain: 'shop.myshopify.com',
      }),
    ).rejects.toThrow(HOSTED_ADDRESS_ERROR_MESSAGE);

    expect(findDomain).not.toHaveBeenCalled();
    expect(createDomain).not.toHaveBeenCalled();
  });

  it('treats a subdomain add as a duplicate of the existing registrable domain', async () => {
    const { domains, findDomain, createDomain } = makeVerificationService({
      domainName: 'x.co.uk',
    });

    await expect(
      domains.addDomain({
        organisationId: 'org-1',
        userId: 'user-1',
        rawDomain: 'www.x.co.uk',
      }),
    ).rejects.toThrow(ConflictException);

    expect(findDomain).toHaveBeenCalledWith({
      where: {
        organisation_id: 'org-1',
        name: 'x.co.uk',
        deleted_at: null,
      },
    });
    expect(createDomain).not.toHaveBeenCalled();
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

  it('issues the verification TXT name at the registrable domain for a new add', async () => {
    const { verification } = makeVerificationService({
      domainName: 'x.co.uk',
    });

    const challenge = await verification.issueChallenge(
      'dom-1',
      'org-1',
      'user-1',
    );

    expect(challenge.txtName).toBe('_emailhealth-verify.x.co.uk');
  });

  it('continues verifying a legacy subdomain row at its stored TXT name', async () => {
    const domainName = 'www.x.co.uk';
    const rawToken = 'legacy-challenge-token';
    const { verification, resolveTxt } = makeVerificationService({
      domainName,
      challenges: [
        {
          id: 'legacy-ver-1',
          token_hash: sha256Hex(rawToken),
          verified_at: null,
          expires_at: new Date(Date.now() + 60_000),
        },
      ],
      txtImpl: jest
        .fn()
        .mockResolvedValue([[`${VERIFICATION_TXT_PREFIX}${rawToken}`]]),
    });

    const result = await verification.verifyOwnership(
      'dom-1',
      'org-1',
      'user-1',
      '1.2.3.4',
    );

    expect(result.verified).toBe(true);
    expect(result.txtName).toBe('_emailhealth-verify.www.x.co.uk');
    expect(resolveTxt).toHaveBeenCalledWith('_emailhealth-verify.www.x.co.uk');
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
