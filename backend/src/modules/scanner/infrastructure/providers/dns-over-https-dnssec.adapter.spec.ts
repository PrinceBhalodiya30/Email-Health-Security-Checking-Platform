import { ConfigService } from '@nestjs/config';
import { SafeHttpClientService } from '../../../../infrastructure/security/safe-http-client.service';
import { DnsOverHttpsDnssecAdapter } from './dns-over-https-dnssec.adapter';

function makeAdapter(get: jest.Mock): DnsOverHttpsDnssecAdapter {
  const config = {
    get: jest.fn((key: string, fallback: unknown) =>
      key === 'DOH_DNSSEC_URL'
        ? 'https://resolver.example/dns-query'
        : fallback,
    ),
  } as unknown as ConfigService;
  return new DnsOverHttpsDnssecAdapter(config, {
    get,
  } as unknown as SafeHttpClientService);
}

describe('DnsOverHttpsDnssecAdapter', () => {
  it('returns UNCONFIGURED when no resolver is configured', async () => {
    const config = {
      get: jest.fn((_key: string, fallback: unknown) => fallback),
    } as unknown as ConfigService;
    const adapter = new DnsOverHttpsDnssecAdapter(config, {
      get: jest.fn(),
    } as unknown as SafeHttpClientService);
    await expect(adapter.checkDnssec('example.com')).resolves.toMatchObject({
      status: 'UNCONFIGURED',
    });
  });

  it('returns INSECURE for unsigned domains and SECURE for signed domains', async () => {
    const unsigned = makeAdapter(
      jest.fn().mockResolvedValue({
        statusCode: 200,
        body: JSON.stringify({ Status: 0, AD: false, Answer: [] }),
      }),
    );
    await expect(
      unsigned.checkDnssec('unsigned.example'),
    ).resolves.toMatchObject({
      status: 'INSECURE',
      adFlag: false,
    });

    const signed = makeAdapter(
      jest.fn().mockResolvedValue({
        statusCode: 200,
        body: JSON.stringify({
          Status: 0,
          AD: true,
          Answer: [
            { type: 6, data: 'ns.example. hostmaster.example. 1 1 1 1' },
          ],
        }),
      }),
    );
    await expect(signed.checkDnssec('example.com')).resolves.toMatchObject({
      status: 'SECURE',
      adFlag: true,
    });
  });

  it('returns BOGUS only when cd=1 returns DNS data after SERVFAIL', async () => {
    const get = jest
      .fn()
      .mockResolvedValueOnce({
        statusCode: 200,
        body: JSON.stringify({ Status: 2, AD: false }),
      })
      .mockResolvedValueOnce({
        statusCode: 200,
        body: JSON.stringify({
          Status: 0,
          AD: false,
          Answer: [
            { type: 6, data: 'ns.example. hostmaster.example. 1 1 1 1' },
          ],
        }),
      });
    await expect(
      makeAdapter(get).checkDnssec('broken.example'),
    ).resolves.toMatchObject({
      status: 'BOGUS',
      adFlag: false,
    });
  });

  it('returns INDETERMINATE when cd=1 also fails or has no answer', async () => {
    const get = jest
      .fn()
      .mockResolvedValueOnce({
        statusCode: 200,
        body: JSON.stringify({ Status: 2, AD: false }),
      })
      .mockResolvedValueOnce({
        statusCode: 200,
        body: JSON.stringify({ Status: 2, AD: false, Answer: [] }),
      });
    await expect(
      makeAdapter(get).checkDnssec('indeterminate.example'),
    ).resolves.toMatchObject({
      status: 'INDETERMINATE',
      adFlag: null,
    });
  });

  it('returns ERROR on provider timeout', async () => {
    const get = jest
      .fn()
      .mockRejectedValue(new Error('DNSSEC provider timed out'));
    await expect(
      makeAdapter(get).checkDnssec('timeout.example'),
    ).resolves.toMatchObject({
      status: 'ERROR',
      adFlag: null,
    });
  });
});
