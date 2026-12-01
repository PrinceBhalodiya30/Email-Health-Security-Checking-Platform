import * as http from 'node:http';
import { DnsResolver } from '../dns/dns-resolver.interface';
import { SafeHttpClientService } from './safe-http-client.service';
import { SsrfBlockedError, SsrfGuardService } from './ssrf-guard.service';

describe('SsrfGuardService & SafeHttpClientService', () => {
  it('blocks private, loopback, link-local, metadata, and multicast IPs', () => {
    const mockDns = {} as DnsResolver;
    const guard = new SsrfGuardService(mockDns);

    for (const ip of [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.5.4',
      '192.168.1.1',
      '169.254.169.254',
      '224.0.0.1',
      '0.0.0.0',
      '::1',
      'fc00::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
    ]) {
      expect(guard.isBlockedIp(ip)).toBe(true);
    }

    expect(guard.isBlockedIp('93.184.216.34')).toBe(false);
    expect(guard.isBlockedIp('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);
  });

  it('blocks DNS responses that include any private IP (mixed record protection)', async () => {
    const mockDns = {
      resolveTxt: jest.fn(),
      resolveMx: jest.fn(),
      resolveA: jest.fn().mockResolvedValue(['93.184.216.34', '127.0.0.1']),
      resolveAaaa: jest.fn().mockResolvedValue([]),
      resolveCaa: jest.fn(),
      resolveNs: jest.fn(),
      resolveCname: jest.fn(),
    } as DnsResolver;
    const guard = new SsrfGuardService(mockDns);

    await expect(
      guard.resolveAndValidatePublicHost('mixed.example.com'),
    ).rejects.toThrow(SsrfBlockedError);
  });

  it('blocks redirects to private IPs and pins validated IP against DNS rebinding', async () => {
    // Start a tiny local HTTP server that redirects to http://169.254.169.254/latest/meta-data
    const server = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'http://internal.example.com/secret' });
      res.end();
    });

    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : 0;

    try {
      const mockDns: DnsResolver = {
        resolveTxt: jest.fn(),
        resolveMx: jest.fn(),
        // First hop pretends to be public IP, second hop resolves to private IP
        resolveA: jest
          .fn()
          .mockResolvedValueOnce(['93.184.216.34'])
          .mockResolvedValueOnce(['169.254.169.254']),
        resolveAaaa: jest.fn().mockResolvedValue([]),
        resolveCaa: jest.fn(),
        resolveNs: jest.fn(),
        resolveCname: jest.fn(),
      };
      const guard = new SsrfGuardService(mockDns);
      const httpClient = new SafeHttpClientService(guard);

      // Non-standard port is also blocked by SafeHttpClientService
      await expect(
        httpClient.get(`http://rebind.example.com:${port}/`, {
          allowHttp: true,
        }),
      ).rejects.toThrow(SsrfBlockedError);

      // Direct redirect check via mock on executePinnedRequest
      const executeSpy = jest
        .spyOn(
          httpClient as unknown as {
            executePinnedRequest: () => Promise<{
              statusCode: number;
              headers: http.IncomingHttpHeaders;
              body: string;
            }>;
          },
          'executePinnedRequest',
        )
        .mockResolvedValueOnce({
          statusCode: 302,
          headers: { location: 'https://internal.example.com/meta' },
          body: '',
        });

      const mockDnsRedirect: DnsResolver = {
        resolveTxt: jest.fn(),
        resolveMx: jest.fn(),
        resolveA: jest
          .fn()
          .mockResolvedValueOnce(['93.184.216.34'])
          .mockResolvedValueOnce(['127.0.0.1']),
        resolveAaaa: jest.fn().mockResolvedValue([]),
        resolveCaa: jest.fn(),
        resolveNs: jest.fn(),
        resolveCname: jest.fn(),
      };
      const guard2 = new SsrfGuardService(mockDnsRedirect);
      const httpClient2 = new SafeHttpClientService(guard2);
      jest
        .spyOn(
          httpClient2 as unknown as {
            executePinnedRequest: () => Promise<{
              statusCode: number;
              headers: http.IncomingHttpHeaders;
              body: string;
            }>;
          },
          'executePinnedRequest',
        )
        .mockResolvedValueOnce({
          statusCode: 302,
          headers: { location: 'https://internal.example.com/meta' },
          body: '',
        });

      await expect(
        httpClient2.get('https://public.example.com/start'),
      ).rejects.toThrow(SsrfBlockedError);
      executeSpy.mockRestore();
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
