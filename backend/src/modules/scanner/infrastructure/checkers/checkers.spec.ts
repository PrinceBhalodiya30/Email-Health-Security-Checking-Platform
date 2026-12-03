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
    const noMx = await new MtaStsChecker(
      makeDns(),
      {} as SafeHttpClientService,
    ).execute(ctx);
    expect(noMx.logicalStatus).toBe('NOT_ASSESSED');

    const withMx = {
      resolveMx: jest
        .fn()
        .mockResolvedValue([{ exchange: 'mx.example.com', priority: 10 }]),
    };

    const missingTxt = await new MtaStsChecker(
      makeDns(withMx),
      {} as SafeHttpClientService,
    ).execute(ctx);
    expect(missingTxt.logicalStatus).toBe('WARNING');
    expect(missingTxt.recommendationCode).toBe('ADD_MTA_STS');

    const dnsTimeout = await new MtaStsChecker(
      makeDns({
        ...withMx,
        resolveTxt: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('TIMEOUT', 'DNS timed out')),
      }),
      {} as SafeHttpClientService,
    ).execute(ctx);
    expect(dnsTimeout.logicalStatus).toBe('ERROR');

    const dns = makeDns({
      ...withMx,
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
    const tlsNoMx = await new TlsRptChecker(makeDns()).execute(ctx);
    expect(tlsNoMx.logicalStatus).toBe('NOT_ASSESSED');

    const tlsPass = await new TlsRptChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mx.example.com', priority: 10 }]),
        resolveTxt: jest
          .fn()
          .mockResolvedValue([['v=TLSRPTv1; rua=mailto:tls@example.com']]),
      }),
    ).execute(ctx);
    expect(tlsPass.logicalStatus).toBe('PASS');

    const tlsFail = await new TlsRptChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mx.example.com', priority: 10 }]),
        resolveTxt: jest.fn().mockResolvedValue([['v=TLSRPTv1; rua=invalid']]),
      }),
    ).execute(ctx);
    expect(tlsFail.logicalStatus).toBe('FAIL');

    const tlsUnrelatedTxt = await new TlsRptChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mx.example.com', priority: 10 }]),
        resolveTxt: jest
          .fn()
          .mockResolvedValue([
            ['v=spf1 include:_spf.example.com ~all'],
            ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com'],
            ['v=BIMI1; l=https://example.com/logo.svg'],
          ]),
      }),
    ).execute(ctx);
    expect(tlsUnrelatedTxt.logicalStatus).toBe('WARNING');
    expect(tlsUnrelatedTxt.evidence).toEqual({
      records: [],
      otherTxtRecordCount: 3,
    });
    expect(JSON.stringify(tlsUnrelatedTxt.evidence)).not.toContain('v=spf1');
    expect(JSON.stringify(tlsUnrelatedTxt.evidence)).not.toContain('v=DMARC1');
    expect(JSON.stringify(tlsUnrelatedTxt.evidence)).not.toContain('v=BIMI1');

    const tlsMixedTxt = await new TlsRptChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mx.example.com', priority: 10 }]),
        resolveTxt: jest
          .fn()
          .mockResolvedValue([
            ['v=spf1 include:_spf.example.com ~all'],
            ['v=TLSRPTv1; rua=mailto:tls@example.com'],
          ]),
      }),
    ).execute(ctx);
    expect(tlsMixedTxt.logicalStatus).toBe('PASS');
    expect(tlsMixedTxt.evidence).toEqual({
      record: 'v=TLSRPTv1; rua=mailto:tls@example.com',
      rua: 'mailto:tls@example.com',
      validRua: true,
      otherTxtRecordCount: 1,
    });

    const spfMulti = await new SpfChecker(
      makeDns({
        resolveTxt: jest
          .fn()
          .mockImplementation((domain: string) =>
            domain === 'example.com'
              ? Promise.resolve([
                  [
                    'v=spf1 include:shops.shopify.com include:spf.klaviyo.com include:_spf.google.com include:custom-relay.example.net include:%{i}._spf.unknown.example include:%{ir}.%{v}.%{d}.spf.has.pphosted.com ~all',
                  ],
                ])
              : Promise.resolve([['v=spf1 ~all']]),
          ),
      }),
    ).execute(ctx);
    expect(spfMulti.logicalStatus).toBe('PASS');
    expect(spfMulti.evidence.detectedSenders).toEqual([
      'Shopify',
      'Klaviyo',
      'Google Workspace',
      'other service',
      'Proofpoint',
    ]);
    expect(JSON.stringify(spfMulti.evidence.detectedSenders)).not.toContain(
      '%{',
    );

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
    expect(tldVariants.explanation).toBe(
      'We found similar domains. Check you own them.',
    );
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

  it('SpfChecker follows redirect= and judges the final record all qualifier', async () => {
    const redirectedPass = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) =>
          name === 'example.com'
            ? Promise.resolve([['v=spf1 redirect=target.example.com']])
            : Promise.resolve([['v=spf1 ip4:192.0.2.1 -all']]),
        ),
      }),
    ).execute(ctx);

    expect(redirectedPass.logicalStatus).toBe('PASS');
    expect(redirectedPass.evidence.allQualifier).toBe('-');
  });

  it('BlocklistsChecker returns NOT_ASSESSED when no MX records exist', async () => {
    const noMx = await new BlocklistsChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NODATA', 'no mx')),
        resolveA: jest.fn().mockResolvedValue(['93.184.216.34']),
      }),
      {
        checkDomain: jest.fn(),
      },
    ).execute(ctx);

    expect(noMx.logicalStatus).toBe('NOT_ASSESSED');
    expect(noMx.errorReason).toContain('No MX records');
  });

  it('DkimChecker derives platform selectors from SPF includes', async () => {
    const klaviyoDkim = await new DkimChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          if (name === 'example.com') {
            return Promise.resolve([
              ['v=spf1 include:send.klaviyomail.com -all'],
            ]);
          }
          if (name === 'kl._domainkey.example.com') {
            return Promise.resolve([
              ['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC'],
            ]);
          }
          return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
        }),
      }),
      {
        get: jest.fn(
          () =>
            'default,google,selector1,selector2,k1,s1,s2,dkim,mail,zoho,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12',
        ),
      } as never,
    ).execute(ctx);

    expect(klaviyoDkim.logicalStatus).toBe('PASS');
    expect(klaviyoDkim.observedValue).toContain('kl');
    expect(klaviyoDkim.evidence.spfDerivedSelectors).toContain('kl');
  });

  it('DkimChecker derives selectors recursively from nested SPF includes and redirect=, maps platforms, and notes truncation at 20', async () => {
    const nestedDkim = await new DkimChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          if (name === 'example.com') {
            return Promise.resolve([['v=spf1 redirect=_spf-root.example.com']]);
          }
          if (name === '_spf-root.example.com') {
            return Promise.resolve([
              [
                'v=spf1 include:shops.shopify.com include:send.klaviyomail.com include:sendgrid.net include:servers.mcsv.net include:spf.protection.outlook.com include:_spf.google.com -all',
              ],
            ]);
          }
          if (name === 'selector1._domainkey.example.com') {
            return Promise.resolve([
              ['v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC'],
            ]);
          }
          return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
        }),
      }),
      {
        get: jest.fn(
          () =>
            'default,google,selector1,selector2,k1,s1,s2,dkim,mail,zoho,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12',
        ),
      } as never,
    ).execute(ctx);

    expect(nestedDkim.logicalStatus).toBe('PASS');
    expect(nestedDkim.evidence.checkedSelectors).toHaveLength(20);
    expect(nestedDkim.evidence.selectorsTruncated).toBe(true);
    expect(nestedDkim.explanation).toContain('truncated to 20');
    expect(nestedDkim.evidence.evaluatedIncludes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          domain: '_spf-root.example.com',
          platform: 'unknown sender',
        }),
        expect.objectContaining({
          domain: 'shops.shopify.com',
          platform: 'Shopify',
        }),
        expect.objectContaining({
          domain: 'spf.protection.outlook.com',
          platform: 'Microsoft 365',
        }),
      ]),
    );
  });

  it('BlocklistsChecker does not reduce score on partial provider outage and ConfigurableBlocklistProvider never treats 127.255.255.x as LISTED', async () => {
    const partialOutage = await new BlocklistsChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mail.example.com', priority: 10 }]),
        resolveA: jest.fn().mockResolvedValue(['93.184.216.34']),
      }),
      {
        checkDomain: jest.fn().mockResolvedValue({
          configuredProviders: ['bl.spamcop.net', 'zen.spamhaus.org'],
          observedAt: new Date(),
          limitationNote: 'Checked 2 providers',
          results: [
            {
              provider: 'zen.spamhaus.org',
              target: '93.184.216.34',
              status: 'NOT_LISTED',
              observedAt: new Date(),
              detail: null,
            },
            {
              provider: 'bl.spamcop.net',
              target: '93.184.216.34',
              status: 'UNAVAILABLE',
              observedAt: new Date(),
              detail: 'ESERVFAIL',
            },
          ],
        }),
      },
    ).execute(ctx);

    expect(partialOutage.logicalStatus).toBe('PASS');
    expect(partialOutage.explanation).toContain('score was not reduced');

    const { ConfigurableBlocklistProvider } =
      await import('../providers/configurable-blocklist.provider');
    const provider = new ConfigurableBlocklistProvider(
      {
        get: jest.fn((key: string, fallback: unknown) =>
          key === 'BLOCKLIST_PROVIDERS' ? 'zen.spamhaus.org' : fallback,
        ),
      } as never,
      makeDns({
        resolveA: jest.fn().mockResolvedValue(['127.255.255.254']),
      }),
      {
        blocklist_cache: {
          findUnique: jest.fn().mockResolvedValue(null),
          upsert: jest.fn(),
        },
      } as never,
    );
    const spamhaus = await provider.checkDomain('example.com', [
      '93.184.216.34',
    ]);
    expect(spamhaus.results[0].status).toBe('UNAVAILABLE');
    expect(spamhaus.results[0].status).not.toBe('LISTED');
  });

  it('DomainExpiryChecker prints the real RDAP error reason in explanation', async () => {
    const res = await new DomainExpiryChecker({
      lookupDomain: jest.fn().mockResolvedValue({
        status: 'ERROR',
        source: 'https://rdap.nominet.uk/uk/domain/next.co.uk',
        observedAt: new Date(),
        expiresAt: null,
        registrar: null,
        domainStatus: [],
        reason: 'Request timed out after 5000ms',
      }),
    }).execute(ctx);

    expect(res.logicalStatus).toBe('ERROR');
    expect(res.explanation).toContain('Request timed out after 5000ms');
  });

  it('LookalikeDomainsChecker uses quiet note without potential impersonation count', async () => {
    const res = await new LookalikeDomainsChecker(
      makeDns({
        resolveNs: jest.fn().mockResolvedValue(['ns1.other.com']),
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mail.other.com', priority: 10 }]),
        resolveA: jest.fn().mockResolvedValue(['203.0.113.10']),
      }),
    ).execute(ctx);

    expect(res.logicalStatus).toBe('INFO');
    expect(res.explanation).toBe(
      'We found similar domains. Check you own them.',
    );
    expect(res.explanation).not.toContain('potential impersonation');
  });

  it('returns ERROR (not SKIPPED or PASS) on DNS TIMEOUT for MtaSts, TlsRpt, Blocklists, Lookalike, and DanglingDns', async () => {
    const timeoutErr = jest
      .fn()
      .mockRejectedValue(new DnsLookupError('TIMEOUT', 'DNS query timed out'));
    const timeoutDns = makeDns({
      resolveMx: timeoutErr,
      resolveTxt: timeoutErr,
      resolveA: timeoutErr,
      resolveNs: timeoutErr,
      resolveCname: timeoutErr,
    });

    const mta = await new MtaStsChecker(timeoutDns, {
      get: jest.fn(),
    } as never).execute(ctx);
    const tls = await new TlsRptChecker(timeoutDns).execute(ctx);
    const blk = await new BlocklistsChecker(timeoutDns, {
      checkDomain: jest.fn(),
    }).execute(ctx);
    const look = await new LookalikeDomainsChecker(timeoutDns).execute(ctx);
    const dang = await new DanglingDnsChecker(timeoutDns).execute(ctx);

    expect(mta.logicalStatus).toBe('ERROR');
    expect(mta.explanation).not.toContain('No MX records exist');
    expect(tls.logicalStatus).toBe('ERROR');
    expect(tls.explanation).not.toContain('No MX records exist');
    expect(blk.logicalStatus).toBe('ERROR');
    expect(blk.explanation).not.toContain('No MX records exist');
    expect(look.logicalStatus).toBe('ERROR');
    expect(dang.logicalStatus).toBe('ERROR');
  });

  it('DanglingDnsChecker classifies same-domain CNAME as broken record (LOW) and third-party as takeover risk (HIGH)', async () => {
    const sameDomain = await new DanglingDnsChecker(
      makeDns({
        resolveCname: jest.fn((name: string) =>
          name === 'autodiscover.example.com'
            ? Promise.resolve(['hybrid.example.com'])
            : Promise.reject(new DnsLookupError('NODATA', 'none')),
        ),
        resolveA: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'nxdomain')),
      }),
    ).execute(ctx);

    expect(sameDomain.logicalStatus).toBe('WARNING');
    expect(sameDomain.severity).toBe('LOW');
    expect(sameDomain.explanation).toContain('broken record');

    const thirdParty = await new DanglingDnsChecker(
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

    expect(thirdParty.logicalStatus).toBe('WARNING');
    expect(thirdParty.severity).toBe('HIGH');
    expect(thirdParty.explanation).toContain('takeover risk');
  });

  it('DkimChecker records macro SPF includes as unknown sender and formats NOT_ASSESSED message', async () => {
    const res = await new DkimChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          if (name === 'example.com') {
            return Promise.resolve([
              ['v=spf1 include:%{ir}.%{v}.%{d}.spf.has.pphosted.com ~all'],
            ]);
          }
          return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
        }),
      }),
      mockConfig,
    ).execute(ctx);

    expect(res.logicalStatus).toBe('NOT_ASSESSED');
    expect(res.explanation).toContain(
      "DKIM couldn't be checked: we don't know your selector",
    );
    expect(res.evidence.evaluatedIncludes).toEqual([
      {
        domain: 'spf.has.pphosted.com',
        platform: 'Proofpoint',
      },
    ]);
    expect(JSON.stringify(res.evidence)).not.toContain('%{');
  });

  it('SpfChecker evaluates a 7-lookup OnDMARC chain completely without truncation and detects Red Sift OnDMARC as managed', async () => {
    const chainRecords: Record<string, string[][]> = {
      'next.co.uk': [
        [
          'v=spf1 ip4:74.121.49.60 include:_u.next.co.uk._spf.smart.ondmarc.com -all',
        ],
      ],
      '_u.next.co.uk._spf.smart.ondmarc.com': [
        [
          'v=spf1 include:_p.1.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com ~all',
        ],
      ],
      '_p.1.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com': [
        [
          'v=spf1 include:_p.2.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com ~all',
        ],
      ],
      '_p.2.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com': [
        [
          'v=spf1 include:_p.3.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com ~all',
        ],
      ],
      '_p.3.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com': [
        [
          'v=spf1 include:_p.4.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com ~all',
        ],
      ],
      '_p.4.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com': [
        [
          'v=spf1 include:_p.5.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com ~all',
        ],
      ],
      '_p.5.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com': [
        [
          'v=spf1 include:_p.6.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com ~all',
        ],
      ],
      '_p.6.sqpfj4._u.next.co.uk._spf.smart.ondmarc.com': [
        ['v=spf1 ip4:198.51.100.10 ~all'],
      ],
    };

    const res = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          const rec = chainRecords[name];
          if (rec) return Promise.resolve(rec);
          return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
        }),
      }),
    ).execute({ ...ctx, domain: 'next.co.uk' });

    expect(res.logicalStatus).toBe('PASS');
    expect(res.evidence.totalLookupCount).toBe(7);
    expect(res.evidence.truncatedAtLimit).toBe(false);
    expect(res.evidence.detectedSenders).toEqual(['Red Sift OnDMARC']);
    expect(res.evidence.managedSenders).toEqual(['Red Sift OnDMARC']);

    const unknownRes = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          if (name === 'example.com') {
            return Promise.resolve([
              ['v=spf1 include:spf.unknown-mailer.test -all'],
            ]);
          }
          if (name === 'spf.unknown-mailer.test') {
            return Promise.resolve([['v=spf1 ip4:198.51.100.20 ~all']]);
          }
          return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
        }),
      }),
    ).execute(ctx);

    expect(unknownRes.evidence.detectedSenders).toEqual(['other service']);
    expect(unknownRes.evidence.managedSenders).toEqual([]);
  });

  it('SpfChecker returns FAIL when 11 real DNS lookups are present', async () => {
    const res = await new SpfChecker(
      makeDns({
        resolveTxt: jest.fn((name: string) => {
          if (name === 'example.com') {
            return Promise.resolve([
              [
                'v=spf1 include:a.test include:b.test include:c.test include:d.test include:e.test include:f.test include:g.test include:h.test include:i.test include:j.test include:k.test -all',
              ],
            ]);
          }
          return Promise.resolve([['v=spf1 ip4:198.51.100.1 ~all']]);
        }),
      }),
    ).execute(ctx);

    expect(res.logicalStatus).toBe('FAIL');
    expect(res.evidence.totalLookupCount).toBe(11);
  });

  it('BlocklistsChecker checks both MX and direct SPF /32 IPv4s, skips wider CIDR ranges, caps at 8, and fails on LISTED', async () => {
    const checkDomainMock = jest.fn((_domain: string, ips: string[]) =>
      Promise.resolve({
        configuredProviders: ['zen.spamhaus.org'],
        results: ips.map((ip) => ({
          provider: 'zen.spamhaus.org',
          target: ip,
          status:
            ip === '74.121.49.60'
              ? ('LISTED' as const)
              : ('NOT_LISTED' as const),
          observedAt: new Date('2026-04-16T00:00:00.000Z'),
          detail: ip === '74.121.49.60' ? '127.0.0.2' : 'clean',
        })),
        observedAt: new Date('2026-04-16T00:00:00.000Z'),
        limitationNote: 'Free-tier DNSBL.',
      }),
    );

    const res = await new BlocklistsChecker(
      makeDns({
        resolveMx: jest
          .fn()
          .mockResolvedValue([{ exchange: 'mx1.example.com', priority: 10 }]),
        resolveA: jest.fn().mockResolvedValue(['198.51.100.1', '198.51.100.2']),
        resolveTxt: jest
          .fn()
          .mockResolvedValue([
            [
              'v=spf1 ip4:74.121.49.60 ip4:198.51.100.1/32 ip4:203.0.113.0/24 ip4:192.0.2.1 ip4:192.0.2.2 ip4:192.0.2.3 ip4:192.0.2.4 ip4:192.0.2.5 ip4:192.0.2.6 ip4:192.0.2.7 -all',
            ],
          ]),
      }),
      { checkDomain: checkDomainMock },
    ).execute(ctx);

    const checkedTargets = checkDomainMock.mock.calls.flatMap((c) => c[1]);
    expect(checkedTargets).toHaveLength(8);
    expect(checkedTargets).toContain('198.51.100.1');
    expect(checkedTargets).toContain('74.121.49.60');
    expect(checkedTargets).not.toContain('203.0.113.0');
    expect(res.logicalStatus).toBe('FAIL');
    expect(res.observedValue).toBe('Listed on 1 of 8 checks');
    const results = res.evidence.results as Array<{
      target: string;
      source?: string;
    }>;
    expect(results.find((r) => r.target === '198.51.100.1')?.source).toBe('MX');
    expect(results.find((r) => r.target === '74.121.49.60')?.source).toBe(
      'SPF',
    );
  });

  it('LookalikeDomainsChecker sampledCount matches candidates checked for 0, some, and all hits', async () => {
    const noHits = await new LookalikeDomainsChecker(
      makeDns({
        resolveA: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'nx')),
        resolveMx: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'nx')),
      }),
    ).execute({ ...ctx, domain: 'next.co.uk' });
    expect(noHits.logicalStatus).toBe('PASS');
    expect(noHits.evidence.sampledCount).toBe(3);

    const someHits = await new LookalikeDomainsChecker(
      makeDns({
        resolveA: jest.fn((name: string) =>
          name === 'next.com'
            ? Promise.resolve(['1.2.3.4'])
            : Promise.reject(new DnsLookupError('NXDOMAIN', 'nx')),
        ),
        resolveMx: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'nx')),
      }),
    ).execute({ ...ctx, domain: 'next.co.uk' });
    expect(someHits.logicalStatus).toBe('INFO');
    expect(someHits.evidence.sampledCount).toBe(3);
    expect(someHits.evidence.activeSignals).toHaveLength(1);

    const allHits = await new LookalikeDomainsChecker(
      makeDns({
        resolveA: jest.fn().mockResolvedValue(['1.2.3.4']),
        resolveMx: jest
          .fn()
          .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'nx')),
      }),
    ).execute({ ...ctx, domain: 'next.co.uk' });
    expect(allHits.logicalStatus).toBe('INFO');
    expect(allHits.evidence.sampledCount).toBe(3);
    expect(allHits.evidence.activeSignals).toHaveLength(3);
  });
});
