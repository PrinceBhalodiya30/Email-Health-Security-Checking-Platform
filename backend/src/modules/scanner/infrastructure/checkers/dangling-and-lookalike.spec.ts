import {
  DnsLookupError,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { SafeHttpClientService } from '../../../../infrastructure/security/safe-http-client.service';
import { CheckerContext } from '../../domain/scanner.types';
import { DanglingDnsChecker } from './dangling-dns.checker';
import { LookalikeDomainsChecker } from './lookalike-domains.checker';

function makeBaseContext(domain: string): CheckerContext {
  return {
    scanId: 'scan-test-1',
    domain,
    rulesVersion: 'v1.0.0',
  };
}

describe('Real subdomain discovery & registrable lookalike handling', () => {
  it('DanglingDnsChecker discovers real subdomains from CT logs and probes them', async () => {
    const resolveCname = jest.fn((fqdn: string) => {
      if (fqdn === 'checkout.myshop.co.uk') {
        return Promise.resolve(['shops.myshopify.com']);
      }
      if (fqdn === 'shops.myshopify.com') {
        return Promise.reject(new DnsLookupError('NODATA', 'No CNAME'));
      }
      return Promise.reject(
        new DnsLookupError('NXDOMAIN', `No CNAME for ${fqdn}`),
      );
    });
    const resolveA = jest.fn().mockResolvedValue(['23.227.38.65']);
    const dns = { resolveCname, resolveA } as unknown as DnsResolver;

    const httpClient = {
      get: jest.fn().mockResolvedValue({
        statusCode: 200,
        finalUrl: 'https://crt.sh/',
        body: JSON.stringify([
          {
            name_value:
              '*.myshop.co.uk\ncheckout.myshop.co.uk\naccount.myshop.co.uk',
          },
          { common_name: 'unrelated.other.com' },
        ]),
      }),
    } as unknown as SafeHttpClientService;

    const checker = new DanglingDnsChecker(dns, httpClient);
    const result = await checker.execute(makeBaseContext('myshop.co.uk'));

    expect(result.logicalStatus).toBe('PASS');
    expect(result.evidence.discoverySource).toBe('ct+standard');
    expect(result.evidence.discoveredSubdomains).toEqual([
      'checkout.myshop.co.uk',
      'account.myshop.co.uk',
    ]);
    expect(result.evidence.activeCnames).toEqual([
      {
        subdomain: 'checkout.myshop.co.uk',
        cnameTarget: 'shops.myshopify.com',
      },
    ]);
  });

  it('DanglingDnsChecker falls back cleanly to standard probes if CT lookup fails', async () => {
    const dns = {
      resolveCname: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
      resolveA: jest.fn(),
    } as unknown as DnsResolver;
    const httpClient = {
      get: jest.fn().mockRejectedValue(new Error('CT timeout')),
    } as unknown as SafeHttpClientService;

    const checker = new DanglingDnsChecker(dns, httpClient);
    const result = await checker.execute(makeBaseContext('example.com'));

    expect(result.logicalStatus).toBe('PASS');
    expect(result.evidence.discoverySource).toBe('standard');
    expect(result.evidence.discoveredSubdomains).toEqual([]);
    expect(result.evidence.checkedCount).toBe(15);
  });

  it('DanglingDnsChecker follows CNAME chains and distinguishes NXDOMAIN, SERVFAIL, loops, and NODATA', async () => {
    const threeHop = {
      resolveCname: jest.fn((fqdn: string) =>
        fqdn === 'old.example.com'
          ? Promise.resolve(['second.example.net'])
          : fqdn === 'second.example.net'
            ? Promise.resolve(['third.external.net'])
            : Promise.reject(new DnsLookupError('NXDOMAIN', 'none')),
      ),
      resolveA: jest.fn(),
    } as unknown as DnsResolver;
    const ownResult = await new DanglingDnsChecker(threeHop, undefined).execute(
      makeBaseContext('example.com'),
    );
    expect(ownResult.evidence.suspectedDangling).toEqual([]);

    const servfail = {
      resolveCname: jest.fn((fqdn: string) =>
        fqdn === 'old.example.com'
          ? Promise.resolve(['second.example.net'])
          : Promise.reject(new DnsLookupError('SERVFAIL', 'resolver refused')),
      ),
      resolveA: jest.fn(),
    } as unknown as DnsResolver;
    const servfailResult = await new DanglingDnsChecker(
      servfail,
      undefined,
    ).execute(makeBaseContext('example.com'));
    expect(servfailResult.logicalStatus).toBe('ERROR');

    const loop = {
      resolveCname: jest.fn((fqdn: string) =>
        fqdn === 'old.example.com'
          ? Promise.resolve(['second.example.net'])
          : Promise.resolve(['old.example.com']),
      ),
      resolveA: jest.fn(),
    } as unknown as DnsResolver;
    const loopResult = await new DanglingDnsChecker(loop, undefined).execute(
      makeBaseContext('example.com'),
    );
    expect(loopResult.logicalStatus).not.toBe('WARNING');

    const nodata = {
      resolveCname: jest.fn((fqdn: string) =>
        fqdn === 'old.example.com'
          ? Promise.resolve(['second.example.net'])
          : Promise.reject(new DnsLookupError('NODATA', 'none')),
      ),
      resolveA: jest.fn().mockResolvedValue(['93.184.216.34']),
    } as unknown as DnsResolver;
    const nodataResult = await new DanglingDnsChecker(
      nodata,
      undefined,
    ).execute(makeBaseContext('example.com'));
    expect(nodataResult.logicalStatus).not.toBe('WARNING');
  });

  it('LookalikeDomainsChecker extracts registrable domain so scanning autodiscover.* never produces autodiscove.*', async () => {
    const probed: string[] = [];
    const dns = {
      resolveA: jest.fn((host: string) => {
        probed.push(host);
        return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
      }),
      resolveMx: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
      resolveNs: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
    } as unknown as DnsResolver;

    const checker = new LookalikeDomainsChecker(dns);
    await checker.execute(makeBaseContext('autodiscover.myshop.co.uk'));

    expect(probed.some((h) => h.startsWith('autodiscove.'))).toBe(false);
    expect(probed).not.toContain('autodiscove.myshop.co.uk');
  });

  it('LookalikeDomainsChecker returns six mixed unique candidates including a hyphen', async () => {
    const probed: string[] = [];
    const dns = {
      resolveA: jest.fn((host: string) => {
        probed.push(host);
        return Promise.reject(new DnsLookupError('NXDOMAIN', 'none'));
      }),
      resolveMx: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
      resolveNs: jest
        .fn()
        .mockRejectedValue(new DnsLookupError('NXDOMAIN', 'none')),
    } as unknown as DnsResolver;
    const result = await new LookalikeDomainsChecker(dns).execute(
      makeBaseContext('next.co.uk'),
    );
    expect(result.evidence.sampledCount).toBe(6);
    expect(probed).toHaveLength(6);
    expect(new Set(probed).size).toBe(6);
    expect(probed).not.toContain('next.co.uk');
    expect(probed.some((host) => host.includes('-'))).toBe(true);
  });
});
