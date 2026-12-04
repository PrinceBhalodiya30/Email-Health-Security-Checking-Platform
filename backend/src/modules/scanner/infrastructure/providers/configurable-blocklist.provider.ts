import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../../../infrastructure/database/prisma.service';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import {
  BlocklistLookupResult,
  BlocklistProvider,
  BlocklistProviderCheck,
} from '../../domain/blocklist-provider.interface';
import { isDnsNotFoundError } from '../checkers/checker.constants';

@Injectable()
export class ConfigurableBlocklistProvider implements BlocklistProvider {
  constructor(
    private readonly configService: ConfigService,
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
    private readonly prisma: PrismaService,
  ) {}

  async checkDomain(
    domain: string,
    ips: string[],
  ): Promise<BlocklistLookupResult> {
    const rawProviders = this.configService.get<string>(
      'BLOCKLIST_PROVIDERS',
      '',
    );
    const providers = rawProviders
      .split(',')
      .map((p) => p.trim().toLowerCase())
      .filter((p) => p.length > 0);

    const observedAt = new Date();
    if (providers.length === 0) {
      return {
        configuredProviders: [],
        results: [],
        observedAt,
        limitationNote:
          'No blocklist providers (BLOCKLIST_PROVIDERS) are configured.',
      };
    }

    // Bound IPv4 targets to avoid unbounded DNS queries
    const ipv4Targets = ips
      .filter((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip))
      .slice(0, 3);

    if (ipv4Targets.length === 0) {
      return {
        configuredProviders: providers,
        results: [],
        observedAt,
        limitationNote: `No IPv4 mail-host addresses resolved for ${domain} to query configured DNSBLs.`,
      };
    }

    const cacheTtlHours = this.configService.get<number>(
      'BLOCKLIST_CACHE_TTL_HOURS',
      6,
    );
    const pairs = providers
      .slice(0, 5)
      .flatMap((provider) => ipv4Targets.map((ip) => ({ provider, ip })));

    const results = await Promise.all(
      pairs.map(({ provider, ip }) =>
        this.checkSingleIp(provider, ip, cacheTtlHours),
      ),
    );

    return {
      configuredProviders: providers,
      results,
      observedAt,
      limitationNote: `Checked ${providers.length} configured DNSBL provider(s); results reflect only those providers at observation time.`,
    };
  }

  private async checkSingleIp(
    provider: string,
    ip: string,
    cacheTtlHours: number,
  ): Promise<BlocklistProviderCheck> {
    const cacheKey = `dnsbl:${provider}:${ip}`;
    const cached = await this.prisma.blocklist_cache.findUnique({
      where: { key: cacheKey },
    });

    if (cached && cached.expires_at.getTime() > Date.now()) {
      const cachedItem = cached.response as unknown as BlocklistProviderCheck;
      return {
        ...cachedItem,
        observedAt: new Date(cachedItem.observedAt),
      };
    }

    const item = await this.queryDnsbl(provider, ip);

    if (item.status !== 'UNAVAILABLE') {
      const now = new Date();
      const expiresAt = new Date(now.getTime() + cacheTtlHours * 3600 * 1000);
      await this.prisma.blocklist_cache.upsert({
        where: { key: cacheKey },
        create: {
          key: cacheKey,
          response: item as unknown as Prisma.InputJsonValue,
          fetched_at: now,
          expires_at: expiresAt,
        },
        update: {
          response: item as unknown as Prisma.InputJsonValue,
          fetched_at: now,
          expires_at: expiresAt,
        },
      });
    }

    return item;
  }

  private async queryDnsbl(
    provider: string,
    ip: string,
  ): Promise<BlocklistProviderCheck> {
    const reversedIp = ip.split('.').reverse().join('.');
    const query = `${reversedIp}.${provider}`;

    try {
      const answers = await this.dnsResolver.resolveA(query);
      const informationalOnly =
        answers.length > 0 &&
        answers.every((a) => a.startsWith('127.255.255.'));
      if (informationalOnly) {
        return {
          provider,
          target: ip,
          status: 'UNAVAILABLE',
          observedAt: new Date(),
          detail: `Provider returned informational/rate-limit code ${answers.join(', ')}`,
        };
      }
      const listed = answers.some(
        (a) => a.startsWith('127.0.0.') && !a.startsWith('127.255.255.'),
      );
      const isPbl = answers.some(
        (a) =>
          provider.includes('spamhaus') &&
          (a === '127.0.0.10' || a === '127.0.0.11'),
      );
      const abuseListed = answers.some(
        (a) =>
          a.startsWith('127.0.0.') &&
          !a.startsWith('127.255.255.') &&
          !(
            provider.includes('spamhaus') &&
            (a === '127.0.0.10' || a === '127.0.0.11')
          ),
      );
      return {
        provider,
        target: ip,
        status: abuseListed
          ? 'ABUSE_LISTED'
          : isPbl
            ? 'POLICY_LISTED'
            : listed
              ? 'ABUSE_LISTED'
              : 'NOT_LISTED',
        observedAt: new Date(),
        detail: isPbl || abuseListed ? `Returned ${answers.join(', ')}` : null,
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        return {
          provider,
          target: ip,
          status: 'NOT_LISTED',
          observedAt: new Date(),
          detail: null,
        };
      }
      return {
        provider,
        target: ip,
        status: 'UNAVAILABLE',
        observedAt: new Date(),
        detail:
          error instanceof Error
            ? error.message
            : 'Blocklist query unavailable',
      };
    }
  }
}
