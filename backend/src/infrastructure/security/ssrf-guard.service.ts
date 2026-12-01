import { isIP } from 'node:net';
import { Inject, Injectable } from '@nestjs/common';
import { DNS_RESOLVER, DnsResolver } from '../dns/dns-resolver.interface';

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (
    (((parts[0] << 24) >>> 0) |
      (parts[1] << 16) |
      (parts[2] << 8) |
      parts[3]) >>>
    0
  );
}

function inIpv4Cidr(ipInt: number, base: string, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (ipv4ToInt(base) & mask);
}

const BLOCKED_IPV4_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], // "This" network
  ['10.0.0.0', 8], // Private RFC1918
  ['100.64.0.0', 10], // CGNAT RFC6598
  ['127.0.0.0', 8], // Loopback
  ['169.254.0.0', 16], // Link-local & cloud metadata (169.254.169.254)
  ['172.16.0.0', 12], // Private RFC1918
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.168.0.0', 16], // Private RFC1918
  ['198.18.0.0', 15], // Benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // Multicast
  ['240.0.0.0', 4], // Reserved / Broadcast
];

@Injectable()
export class SsrfGuardService {
  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  isBlockedIp(rawIp: string): boolean {
    const ip = rawIp.trim().toLowerCase();
    const version = isIP(ip);
    if (version === 0) {
      return true;
    }

    if (version === 4) {
      const ipInt = ipv4ToInt(ip);
      return BLOCKED_IPV4_CIDRS.some(([base, prefix]) =>
        inIpv4Cidr(ipInt, base, prefix),
      );
    }

    // IPv6 checks
    if (ip === '::' || ip === '::1') {
      return true;
    }

    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (ip.startsWith('::ffff:')) {
      const mapped = ip.slice('::ffff:'.length);
      if (isIP(mapped) === 4) {
        return this.isBlockedIp(mapped);
      }
      const hexParts = mapped.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return this.isBlockedIp(v4);
        }
      }
      return true;
    }

    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8), discard (100::/64)
    const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
    if (
      (firstHextet & 0xfe00) === 0xfc00 || // fc00::/7
      (firstHextet & 0xffc0) === 0xfe80 || // fe80::/10
      (firstHextet & 0xff00) === 0xff00 || // ff00::/8
      ip.startsWith('100::')
    ) {
      return true;
    }

    return false;
  }

  /**
   * Resolves A and AAAA records for a hostname and rejects if any resolved IP
   * is private, loopback, link-local, multicast, reserved, or if no public IP exists.
   */
  async resolveAndValidatePublicHost(
    hostname: string,
  ): Promise<{ addresses: Array<{ address: string; family: 4 | 6 }> }> {
    const [v4Result, v6Result] = await Promise.allSettled([
      this.dnsResolver.resolveA(hostname),
      this.dnsResolver.resolveAaaa(hostname),
    ]);

    const addresses: Array<{ address: string; family: 4 | 6 }> = [];

    if (v4Result.status === 'fulfilled') {
      for (const addr of v4Result.value) {
        if (this.isBlockedIp(addr)) {
          throw new SsrfBlockedError(
            'Target host resolved to a restricted IPv4 address',
          );
        }
        addresses.push({ address: addr, family: 4 });
      }
    }

    if (v6Result.status === 'fulfilled') {
      for (const addr of v6Result.value) {
        if (this.isBlockedIp(addr)) {
          throw new SsrfBlockedError(
            'Target host resolved to a restricted IPv6 address',
          );
        }
        addresses.push({ address: addr, family: 6 });
      }
    }

    if (addresses.length === 0) {
      throw new SsrfBlockedError(
        'Target host did not resolve to any public IP address',
      );
    }

    return { addresses };
  }
}
