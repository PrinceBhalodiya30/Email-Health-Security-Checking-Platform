import * as dns from 'node:dns/promises';
import { ConfigService } from '@nestjs/config';
import { DnsLookupError } from './dns-resolver.interface';
import { NodeDnsAdapter } from './node-dns.adapter';

jest.mock('node:dns/promises', () => ({
  resolveMx: jest.fn(),
  resolve4: jest.fn(),
  resolveNs: jest.fn(),
}));

describe('NodeDnsAdapter transient retry', () => {
  afterEach(() => {
    jest.clearAllMocks();
  });

  const fastConfig = {
    get: jest.fn((key: string, fallback: unknown) => {
      if (key === 'DNS_RETRY_DELAY_MS') return 1;
      if (key === 'DNS_TIMEOUT_MS') return 500;
      return fallback;
    }),
  } as unknown as ConfigService;

  it('retries up to 2 times on transient SERVFAIL/TIMEOUT and succeeds on 3rd attempt', async () => {
    const adapter = new NodeDnsAdapter(fastConfig);
    const err = Object.assign(new Error('SERVFAIL'), { code: 'ESERVFAIL' });
    const mockResolveMx = dns.resolveMx as jest.Mock;
    mockResolveMx
      .mockRejectedValueOnce(err)
      .mockRejectedValueOnce(err)
      .mockResolvedValueOnce([{ exchange: 'mx.example.com', priority: 10 }]);

    const res = await adapter.resolveMx('example.com');
    expect(mockResolveMx).toHaveBeenCalledTimes(3);
    expect(res).toEqual([{ exchange: 'mx.example.com', priority: 10 }]);
  });

  it('stops after 2 retries (3 total attempts) when transient errors persist', async () => {
    const adapter = new NodeDnsAdapter(fastConfig);
    const err = Object.assign(new Error('ETIMEOUT'), { code: 'ETIMEOUT' });
    const mockResolve4 = dns.resolve4 as jest.Mock;
    mockResolve4.mockRejectedValue(err);

    await expect(adapter.resolveA('example.com')).rejects.toBeInstanceOf(
      DnsLookupError,
    );
    expect(mockResolve4).toHaveBeenCalledTimes(3);
  });

  it('does not retry on authoritative NXDOMAIN', async () => {
    const adapter = new NodeDnsAdapter(fastConfig);
    const err = Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
    const mockResolveNs = dns.resolveNs as jest.Mock;
    mockResolveNs.mockRejectedValue(err);

    await expect(adapter.resolveNs('missing.example')).rejects.toMatchObject({
      code: 'NXDOMAIN',
    });
    expect(mockResolveNs).toHaveBeenCalledTimes(1);
  });

  it('maps EREFUSED to REFUSED and retries it as a transient error', async () => {
    const adapter = new NodeDnsAdapter(fastConfig);
    const err = Object.assign(new Error('REFUSED'), { code: 'EREFUSED' });
    const mockResolveMx = dns.resolveMx as jest.Mock;
    mockResolveMx
      .mockRejectedValueOnce(err)
      .mockRejectedValueOnce(err)
      .mockResolvedValueOnce([{ exchange: 'mx.example.com', priority: 10 }]);

    await expect(adapter.resolveMx('refused.example')).resolves.toEqual([
      { exchange: 'mx.example.com', priority: 10 },
    ]);
    expect(mockResolveMx).toHaveBeenCalledTimes(3);

    mockResolveMx.mockRejectedValue(err);
    await expect(adapter.resolveMx('persistent.example')).rejects.toMatchObject(
      {
        code: 'REFUSED',
      },
    );
  });
});
