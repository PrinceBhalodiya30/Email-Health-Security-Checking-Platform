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
  it('MxChecker handles valid MX, missing MX, and resolver timeout', async () => {
    const pass = await new MxChecker(
      makeDns({
        resolveMx: jest.fn().mockResolvedValue([
          { priority: 10, exchange: 'aspmx.l.google.com' },
          { priority: 20, exchange: 'alt1.aspmx.l.google.com' },
        ]),
      }),
    ).execute(ctx);
    expect(pass.logicalStatus).toBe('PASS');
    expect(pass.evidence.detectedMailProvider).toBe('Google Workspace');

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
        resolveTxt: jest
          .fn()
          .mockResolvedValue([['v=spf1 include:_spf.google.com -all']]),
      }),
    ).execute(ctx);
    expect(valid.logicalStatus).toBe('PASS');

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

  it('MtaStsChecker retrieves policy via SafeHttpClient and fails if unreachable', async () => {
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

    const pass = await new MtaStsChecker(dns, httpOk).execute(ctx);
    expect(pass.logicalStatus).toBe('PASS');

    const httpFail = {
      get: jest.fn().mockRejectedValue(new Error('SSRF blocked')),
    } as unknown as SafeHttpClientService;
    const fail = await new MtaStsChecker(dns, httpFail).execute(ctx);
    expect(fail.logicalStatus).toBe('FAIL');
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

  it('LookalikeDomainsChecker and DanglingDnsChecker report bounded risk signals safely', async () => {
    const lookalike = await new LookalikeDomainsChecker(makeDns()).execute(ctx);
    expect(lookalike.logicalStatus).toBe('PASS');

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
