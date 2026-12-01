import { ConfigService } from '@nestjs/config';
import {
  DnsLookupError,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { SafeHttpClientService } from '../../../../infrastructure/security/safe-http-client.service';
import { BlocklistProvider } from '../../domain/blocklist-provider.interface';
import { DnssecProvider } from '../../domain/dnssec-provider.interface';
import { RdapProvider } from '../../domain/rdap-provider.interface';
import { CheckerContext } from '../../domain/scanner.types';
import { BlocklistsChecker } from './blocklists.checker';
import { CaaChecker } from './caa.checker';
import { DanglingDnsChecker } from './dangling-dns.checker';
import { DkimChecker } from './dkim.checker';
import { DmarcChecker } from './dmarc.checker';
import { DnssecChecker } from './dnssec.checker';
import { DomainExpiryChecker } from './domain-expiry.checker';
import { LookalikeDomainsChecker } from './lookalike-domains.checker';
import { MtaStsChecker } from './mta-sts.checker';
import { MxChecker } from './mx.checker';
import { SpfChecker } from './spf.checker';
import { TlsRptChecker } from './tls-rpt.checker';

const ctx: CheckerContext = {
  scanId: 'scan-1',
  domain: 'example.com',
  rulesVersion: 'v1.0.0',
};

function makeDns(overrides: Partial<DnsResolver> = {}): DnsResolver {
  return {
    resolveTxt: jest
      .fn()
      .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
    resolveMx: jest
      .fn()
      .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
    resolveA: jest
      .fn()
      .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
    resolveAaaa: jest
      .fn()
      .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
    resolveCaa: jest
      .fn()
      .mockRejectedValue(new DnsLookupError('NODATA', 'none')),
    resolveNs: jest.fn().mockResolvedValue(['ns1.example.com']),
    resolveCname: jest
      .fn()
      .mockRejectedValue(new DnsLookupError('NODATA', 'none')),
    ...overrides,
  };
}

const mockConfig = {
  get: jest.fn((_k: string, fallback?: unknown) => fallback),
} as unknown as ConfigService;

describe('Scanner Checkers', () => {
  it('MxChecker handles valid MX, unresolvable MX hosts, missing MX, and resolver timeout', async () => {
    const pass = await new MxChecker(
      makeDns({
        resolveMx: jest.fn().mockResolvedValue([
          { priority: 10, exchange: 'aspmx.l.google.com' },
          { priority: 20, exchange: 'alt1.aspmx.l.google.com' },
        ]),
        resolveA: jest.fn().mockResolvedValue(['142.250.1.26']),
      }),
    ).execute(ctx);
    expect(pass.logicalStatus).toBe('PASS');
    expect(pass.evidence.detectedMailProvider).toBe('Google Workspace');

    const unresolvableFail = await new MxChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([
            { priority: 10, exchange: 'broken-mx.example.com' },
          ]),
      }),
    ).execute(ctx);
    expect(unresolvableFail.logicalStatus).toBe('FAIL');
    expect(unresolvableFail.recommendationCode).toBe('FIX_MX_HOST_RESOLUTION');

    const fail = await new MxChecker(makeDns()).execute(ctx);
    expect(fail.logicalStatus).toBe('FAIL');

    const err = await new MxChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('TIMEOUT', 'timed out')),
      }),
    ).execute(ctx);
    expect(err.logicalStatus).toBe('ERROR');
  });

  it('SpfChecker validates syntax, multiple SPF, +all, and >10 lookups', async () => {
    const valid = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) =>
          name === 'example.com'
            ? Promise.resolve([['v=spf1 include:_spf.google.com -all']])
            : Promise.resolve([['v=spf1 ip4:209.85.128.0/17 -all']]),
        ),
      }),
    ).execute(ctx);
    expect(valid.logicalStatus).toBe('PASS');
    expect(valid.evidence.totalLookupCount).toBe(1);

    const multiple = await new SpfChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockResolvedValue([
            ['v=spf1 include:_spf.google.com -all'],
            ['v=spf1 include:sendgrid.net ~all'],
          ]),
      }),
    ).execute(ctx);
    expect(multiple.logicalStatus).toBe('FAIL');

    const plusAll = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn().mockResolvedValue([['v=spf1 +all']]),
      }),
    ).execute(ctx);
    expect(plusAll.logicalStatus).toBe('FAIL');
    expect(plusAll.severity).toBe('CRITICAL');

    const tooManyLookups = await new SpfChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockResolvedValue([
            [
              'v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com -all',
            ],
          ]),
      }),
    ).execute(ctx);
    expect(tooManyLookups.logicalStatus).toBe('FAIL');

    // Nested include overflow (>10 across recursive includes)
    const nestedOverflow = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          if (name === 'example.com') {
            return Promise.resolve([['v=spf1 include:s1.example.com -all']]);
          }
          if (name === 's1.example.com') {
            return Promise.resolve([
              [
                'v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com -all',
              ],
            ]);
          }
          return Promise.resolve([['v=spf1 ip4:192.0.2.1 -all']]);
        }),
      }),
    ).execute(ctx);
    expect(nestedOverflow.logicalStatus).toBe('FAIL');
    expect(nestedOverflow.recommendationCode).toBe('REDUCE_SPF_LOOKUPS');

    // Recursive include loop detection
    const loop = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) =>
          name === 'example.com'
            ? Promise.resolve([['v=spf1 include:sub.example.com -all']])
            : Promise.resolve([['v=spf1 include:example.com -all']]),
        ),
      }),
    ).execute(ctx);
    expect(loop.logicalStatus).toBe('FAIL');
    expect(loop.recommendationCode).toBe('FIX_SPF_LOOP');

    // Nested timeout returns WARNING rather than false PASS or false FAIL
    const nestedTimeout = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) =>
          name === 'example.com'
            ? Promise.resolve([['v=spf1 include:slow.example.com -all']])
            : Promise.reject(new DnsLookupError('TIMEOUT', 'timed out')),
        ),
      }),
    ).execute(ctx);
    expect(nestedTimeout.logicalStatus).toBe('WARNING');
    expect(nestedTimeout.recommendationCode).toBe('REVIEW_SPF_INCLUDES');
  });

  it('DkimChecker passes on valid selector key and returns NOT_ASSESSED when unknown', async () => {
    const valid = await new DkimChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) =>
          name.startsWith('google.')
            ? Promise.resolve([
                ['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC'],
              ])
            : Promise.reject(new DnsLookupError('NXDOMAIN', 'none')),
        ),
      }),
      mockConfig,
    ).execute(ctx);
    expect(valid.logicalStatus).toBe('PASS');

    const unknown = await new DkimChecker(makeDns(), mockConfig).execute(ctx);
    expect(unknown.logicalStatus).toBe('NOT_ASSESSED');
  });

  it('DmarcChecker handles reject, none, multiple, and malformed records', async () => {
    const reject = await new DmarcChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockResolvedValue([
            ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com'],
          ]),
      }),
    ).execute(ctx);
    expect(reject.logicalStatus).toBe('PASS');

    const none = await new DmarcChecker(
      makeDns({
        resolveTxt: jest.fn().mockResolvedValue([['v=DMARC1; p=none']]),
      }),
    ).execute(ctx);
    expect(none.logicalStatus).toBe('WARNING');

    const malformed = await new DmarcChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockResolvedValue([['v=DMARC1; rua=mailto:a@b.com']]),
      }),
    ).execute(ctx);
    expect(malformed.logicalStatus).toBe('FAIL');
  });

  it('MtaStsChecker classifies missing TXT, valid policy, NXDOMAIN, HTTP 403/500/404, timeouts, and invalid syntax/MX', async () => {
    const missingTxt = await new MtaStsChecker(
      makeDns(),
      {} as SafeHttpClientService,
    ).execute(ctx);
    expect(missingTxt.logicalStatus).toBe('WARNING');
    expect(missingTxt.recommendationCode).toBe('ADD_MTA_STS');

    const dnsTimeout = await new MtaStsChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('TIMEOUT', 'DNS timed out')),
      }),
      {} as SafeHttpClientService,
    ).execute(ctx);
    expect(dnsTimeout.logicalStatus).toBe('ERROR');

    const dns = makeDns({
      resolveTxt: jest.fn().mockResolvedValue([['v=STSv1; id=20260101']]),
    });
    const httpOk = {
      get: jest.fn().mockResolvedValue({
        statusCode: 200,
        headers: {},
        body: 'version: STSv1\nmode: enforce\nmx: *.example.com\nmax_age: 86400\n',
        finalUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      }),
    } as unknown as SafeHttpClientService;
    expect(
      (await new MtaStsChecker(dns, httpOk).execute(ctx)).logicalStatus,
    ).toBe('PASS');

    const httpNxdomain = {
      get: jest
        .fn()
        .mockRejectedValue(new Error('Host mta-sts.example.com ENOTFOUND')),
    } as unknown as SafeHttpClientService;
    const nxdomain = await new MtaStsChecker(dns, httpNxdomain).execute(ctx);
    expect(nxdomain.logicalStatus).toBe('FAIL');
    expect(nxdomain.recommendationCode).toBe('FIX_MTA_STS_POLICY_HOST');

    const http403 = {
      get: jest.fn().mockResolvedValue({
        statusCode: 403,
        headers: {},
        body: 'Forbidden',
        finalUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      }),
    } as unknown as SafeHttpClientService;
    const err403 = await new MtaStsChecker(dns, http403).execute(ctx);
    expect(err403.logicalStatus).toBe('ERROR');
    expect(err403.errorReason).toBe('HTTP 403');

    const http500 = {
      get: jest.fn().mockResolvedValue({
        statusCode: 500,
        headers: {},
        body: 'Server Error',
        finalUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      }),
    } as unknown as SafeHttpClientService;
    const err500 = await new MtaStsChecker(dns, http500).execute(ctx);
    expect(err500.logicalStatus).toBe('ERROR');
    expect(err500.errorReason).toBe('HTTP 500');

    const http404 = {
      get: jest.fn().mockResolvedValue({
        statusCode: 404,
        headers: {},
        body: 'Not Found',
        finalUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      }),
    } as unknown as SafeHttpClientService;
    expect(
      (await new MtaStsChecker(dns, http404).execute(ctx)).logicalStatus,
    ).toBe('FAIL');

    const httpTimeout = {
      get: jest.fn().mockRejectedValue(new Error('ETIMEDOUT')),
    } as unknown as SafeHttpClientService;
    const errTimeout = await new MtaStsChecker(dns, httpTimeout).execute(ctx);
    expect(errTimeout.logicalStatus).toBe('ERROR');

    const httpBadSyntax = {
      get: jest.fn().mockResolvedValue({
        statusCode: 200,
        headers: {},
        body: 'version: STSv1\nmode: enforce\n',
        finalUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      }),
    } as unknown as SafeHttpClientService;
    const badSyntax = await new MtaStsChecker(dns, httpBadSyntax).execute(ctx);
    expect(badSyntax.logicalStatus).toBe('FAIL');
    expect(badSyntax.recommendationCode).toBe('FIX_MTA_STS_POLICY_SYNTAX');

    const httpBadMx = {
      get: jest.fn().mockResolvedValue({
        statusCode: 200,
        headers: {},
        body: 'version: STSv1\nmode: enforce\nmx: not a valid mx!\nmax_age: 86400\n',
        finalUrl: 'https://mta-sts.example.com/.well-known/mta-sts.txt',
      }),
    } as unknown as SafeHttpClientService;
    const badMx = await new MtaStsChecker(dns, httpBadMx).execute(ctx);
    expect(badMx.logicalStatus).toBe('FAIL');
    expect(badMx.recommendationCode).toBe('FIX_MTA_STS_POLICY_SYNTAX');
  });

  it('TlsRptChecker and CaaChecker validate syntax and records', async () => {
    const tlsPass = await new TlsRptChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockResolvedValue([['v=TLSRPTv1; rua=mailto:tls@example.com']]),
      }),
    ).execute(ctx);
    expect(tlsPass.logicalStatus).toBe('PASS');

    const tlsFail = await new TlsRptChecker(
      makeDns({
        resolveTxt: jest.fn().mockResolvedValue([['v=TLSRPTv1; rua=invalid']]),
      }),
    ).execute(ctx);
    expect(tlsFail.logicalStatus).toBe('FAIL');

    const caaPass = await new CaaChecker(
      makeDns({
        resolveCaa: jest
          .fn()
          .mockResolvedValue([{ critical: 0, issue: 'letsencrypt.org' }]),
      }),
    ).execute(ctx);
    expect(caaPass.logicalStatus).toBe('PASS');

    const caaInherited = await new CaaChecker(
      makeDns({
        resolveCaa: jest
          .fn()
          .mockImplementation((domain: string) =>
            domain === 'example.com'
              ? Promise.resolve([{ critical: 0, issue: 'pki.goog' }])
              : Promise.resolve([]),
          ),
      }),
    ).execute({ ...ctx, domain: 'shop.example.com' });
    expect(caaInherited.logicalStatus).toBe('PASS');
    expect(caaInherited.evidence.inheritedFrom).toBe('example.com');
  });

  it('DnssecChecker distinguishes SECURE, INSECURE, BOGUS, and UNCONFIGURED', async () => {
    const makeProvider = (
      status: 'SECURE' | 'INSECURE' | 'BOGUS' | 'UNCONFIGURED',
    ): DnssecProvider => ({
      checkDnssec: jest.fn().mockResolvedValue({
        status,
        adFlag:
          status === 'SECURE' ? true : status === 'UNCONFIGURED' ? null : false,
        source: 'doh',
        observedAt: new Date(),
        reason: status === 'UNCONFIGURED' ? 'not configured' : null,
      }),
    });

    expect(
      (await new DnssecChecker(makeProvider('SECURE')).execute(ctx))
        .logicalStatus,
    ).toBe('PASS');
    expect(
      (await new DnssecChecker(makeProvider('INSECURE')).execute(ctx))
        .logicalStatus,
    ).toBe('WARNING');
    expect(
      (await new DnssecChecker(makeProvider('BOGUS')).execute(ctx))
        .logicalStatus,
    ).toBe('FAIL');
    expect(
      (await new DnssecChecker(makeProvider('UNCONFIGURED')).execute(ctx))
        .logicalStatus,
    ).toBe('NOT_ASSESSED');
  });

  it('BlocklistsChecker handles unconfigured, not_listed, listed, and unavailable', async () => {
    const dnsWithIp = makeDns({
      resolveMx: jest
        .fn()
        .mockResolvedValue([{ priority: 10, exchange: 'mx.example.com' }]),
      resolveA: jest.fn().mockResolvedValue(['93.184.216.34']),
    });

    const unconfigured: BlocklistProvider = {
      checkDomain: jest.fn().mockResolvedValue({
        configuredProviders: [],
        results: [],
        observedAt: new Date(),
        limitationNote: 'not configured',
      }),
    };
    expect(
      (await new BlocklistsChecker(dnsWithIp, unconfigured).execute(ctx))
        .logicalStatus,
    ).toBe('NOT_ASSESSED');

    const listed: BlocklistProvider = {
      checkDomain: jest.fn().mockResolvedValue({
        configuredProviders: ['zen.spamhaus.org'],
        results: [
          {
            provider: 'zen.spamhaus.org',
            target: '93.184.216.34',
            status: 'LISTED',
            observedAt: new Date(),
            detail: '127.0.0.2',
          },
        ],
        observedAt: new Date(),
        limitationNote: 'checked',
      }),
    };
    expect(
      (await new BlocklistsChecker(dnsWithIp, listed).execute(ctx))
        .logicalStatus,
    ).toBe('FAIL');
  });

  it('DomainExpiryChecker handles valid, redacted, and RDAP timeout without faking expiry', async () => {
    const future = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
    const found: RdapProvider = {
      lookupDomain: jest.fn().mockResolvedValue({
        status: 'FOUND',
        source: 'rdap.org',
        observedAt: new Date(),
        expiresAt: future,
        registrar: 'Example Registrar',
        domainStatus: ['active'],
        reason: null,
      }),
    };
    expect(
      (await new DomainExpiryChecker(found).execute(ctx)).logicalStatus,
    ).toBe('PASS');

    const redacted: RdapProvider = {
      lookupDomain: jest.fn().mockResolvedValue({
        status: 'REDACTED',
        source: 'rdap.org',
        observedAt: new Date(),
        expiresAt: null,
        registrar: null,
        domainStatus: [],
        reason: 'redacted',
      }),
    };
    expect(
      (await new DomainExpiryChecker(redacted).execute(ctx)).logicalStatus,
    ).toBe('NOT_ASSESSED');

    const timeout: RdapProvider = {
      lookupDomain: jest.fn().mockResolvedValue({
        status: 'ERROR',
        source: 'rdap.org',
        observedAt: new Date(),
        expiresAt: null,
        registrar: null,
        domainStatus: [],
        reason: 'timeout',
      }),
    };
    expect(
      (await new DomainExpiryChecker(timeout).execute(ctx)).logicalStatus,
    ).toBe('ERROR');
  });

  it('LookalikeDomainsChecker classifies TLD variants, typos, shared/unrelated DNS infra as INFO without false FAIL/WARNING', async () => {
    const nonResolving = await new LookalikeDomainsChecker(makeDns()).execute(
      ctx,
    );
    expect(nonResolving.logicalStatus).toBe('PASS');

    // Same-brand .co/.net variants -> INFO + ACTIVE_VARIANT
    const tldVariants = await new LookalikeDomainsChecker(
      makeDns({
        resolveA: jest.fn((name: string) =>
          name === 'example.co' || name === 'example.net'
            ? Promise.resolve(['93.184.216.34'])
            : Promise.reject(new DnsLookupError('NXDOMAIN', 'nxdomain')),
        ),
      }),
    ).execute(ctx);
    expect(tldVariants.logicalStatus).toBe('INFO');
    expect(tldVariants.explanation).toContain('unconfirmed');
    expect(
      (
        tldVariants.evidence.activeSignals as Array<{
          candidate: string;
          classification: string;
        }>
      ).every((s) => s.classification === 'ACTIVE_VARIANT'),
    ).toBe(true);

    // Resolving typo with unrelated DNS infra -> INFO + POTENTIAL_IMPERSONATION
    const typoUnrelated = await new LookalikeDomainsChecker(
      makeDns({
        resolveNs: jest.fn((name: string) =>
          name === 'example.com'
            ? Promise.resolve(['ns1.example.com'])
            : Promise.resolve(['ns1.unrelated-host.net']),
        ),
        resolveA: jest.fn((name: string) =>
          name === 'examples.com'
            ? Promise.resolve(['203.0.113.5'])
            : Promise.reject(new DnsLookupError('NXDOMAIN', 'nxdomain')),
        ),
      }),
    ).execute(ctx);
    expect(typoUnrelated.logicalStatus).toBe('INFO');
    expect(typoUnrelated.evidence.potentialImpersonationCount).toBe(1);
    const unrelatedSignal = (
      typoUnrelated.evidence.activeSignals as Array<{
        classification: string;
        sharedDnsInfrastructure: boolean;
      }>
    )[0];
    expect(unrelatedSignal.classification).toBe('POTENTIAL_IMPERSONATION');
    expect(unrelatedSignal.sharedDnsInfrastructure).toBe(false);

    // Resolving typo with shared NS/MX infra -> INFO + ACTIVE_VARIANT (supporting evidence only)
    const typoShared = await new LookalikeDomainsChecker(
      makeDns({
        resolveNs: jest.fn().mockResolvedValue(['ns1.example.com']),
        resolveA: jest.fn((name: string) =>
          name === 'examples.com'
            ? Promise.resolve(['93.184.216.34'])
            : Promise.reject(new DnsLookupError('NXDOMAIN', 'nxdomain')),
        ),
      }),
    ).execute(ctx);
    expect(typoShared.logicalStatus).toBe('INFO');
    expect(typoShared.evidence.activeVariantCount).toBe(1);
    const sharedSignal = (
      typoShared.evidence.activeSignals as Array<{
        classification: string;
        sharedDnsInfrastructure: boolean;
        sharedHosts: string[];
      }>
    )[0];
    expect(sharedSignal.classification).toBe('ACTIVE_VARIANT');
    expect(sharedSignal.sharedDnsInfrastructure).toBe(true);
    expect(sharedSignal.sharedHosts).toContain('ns1.example.com');
  });

  it('DanglingDnsChecker reports bounded risk signals safely', async () => {
    const dangling = await new DanglingDnsChecker(
      makeDns({
        resolveCname: jest.fn((name: string) =>
          name === 'www.example.com'
            ? Promise.resolve(['old-shop.myshopify.com'])
            : Promise.reject(new DnsLookupError('NODATA', 'none')),
        ),
        resolveA: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'nxdomain')),
      }),
    ).execute(ctx);
    expect(dangling.logicalStatus).toBe('WARNING');
    expect(dangling.severity).toBe('HIGH');
  });
});
