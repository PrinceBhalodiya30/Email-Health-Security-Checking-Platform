import { Inject, Injectable } from '@nestjs/common';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import {
  BLOCKLIST_PROVIDER,
  BlocklistProvider,
} from '../../domain/blocklist-provider.interface';
import { DomainChecker } from '../../domain/checker.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import { DOMAIN_CHECKER_VERSION } from './checker.constants';

@Injectable()
export class BlocklistsChecker implements DomainChecker {
  readonly checkType = 'BLOCKLISTS' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
    @Inject(BLOCKLIST_PROVIDER)
    private readonly blocklistProvider: BlocklistProvider,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const ips: string[] = [];
    try {
      const mx = await this.dnsResolver.resolveMx(context.domain);
      const exchanges = mx
        .slice(0, 3)
        .map((r) => r.exchange)
        .filter((ex) => Boolean(ex) && ex !== '.');
      const v4Lists = await Promise.all(
        exchanges.map((ex) =>
          this.dnsResolver.resolveA(ex).catch(() => [] as string[]),
        ),
      );
      for (const v4 of v4Lists) {
        ips.push(...v4);
      }
    } catch {
      // Fallback to apex A record if MX absent
    }

    if (ips.length === 0) {
      try {
        const apexA = await this.dnsResolver.resolveA(context.domain);
        ips.push(...apexA);
      } catch {
        // No A record
      }
    }

    const uniqueIps = [...new Set(ips)].slice(0, 3);
    const lookup = await this.blocklistProvider.checkDomain(
      context.domain,
      uniqueIps,
    );

    if (
      lookup.configuredProviders.length === 0 ||
      lookup.results.length === 0
    ) {
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'NOT_ASSESSED',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'Mail-host IPs not listed on configured blocklists',
        evidence: {
          configuredProviders: lookup.configuredProviders,
          checkedIps: uniqueIps,
          limitation: lookup.limitationNote,
        },
        source: 'blocklist-provider',
        observedAt: lookup.observedAt,
        explanation: lookup.limitationNote,
        recommendationCode: null,
        errorReason: lookup.limitationNote,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const listed = lookup.results.filter((r) => r.status === 'LISTED');
    const unavailable = lookup.results.filter(
      (r) => r.status === 'UNAVAILABLE',
    );
    const notListed = lookup.results.filter((r) => r.status === 'NOT_LISTED');

    if (listed.length > 0) {
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'FAIL',
        severity: 'CRITICAL',
        observedValue: listed
          .map((l) => `${l.target}@${l.provider}`)
          .join(', '),
        expectedCondition: 'Not listed on configured DNSBLs',
        evidence: {
          configuredProviders: lookup.configuredProviders,
          results: lookup.results,
          limitation: lookup.limitationNote,
        },
        source: lookup.configuredProviders.join(','),
        observedAt: lookup.observedAt,
        explanation: `Mail-host IP(s) listed on ${listed.length} configured blocklist check(s).`,
        recommendationCode: 'INVESTIGATE_BLOCKLIST_LISTING',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    if (notListed.length === 0 && unavailable.length > 0) {
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'Configured blocklist providers reachable',
        evidence: {
          configuredProviders: lookup.configuredProviders,
          results: lookup.results,
        },
        source: lookup.configuredProviders.join(','),
        observedAt: lookup.observedAt,
        explanation:
          'All configured blocklist providers were unavailable at check time.',
        recommendationCode: null,
        errorReason: 'Blocklist providers unavailable',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    return {
      checkType: this.checkType,
      category: 'DELIVERY',
      logicalStatus: unavailable.length > 0 ? 'WARNING' : 'PASS',
      severity: 'LOW',
      observedValue: `not_listed (${notListed.length} check(s))`,
      expectedCondition: 'Not listed on configured blocklists',
      evidence: {
        configuredProviders: lookup.configuredProviders,
        results: lookup.results,
        limitation: lookup.limitationNote,
      },
      source: lookup.configuredProviders.join(','),
      observedAt: lookup.observedAt,
      explanation:
        unavailable.length > 0
          ? `Not listed on ${notListed.length} check(s); ${unavailable.length} provider check(s) were unavailable.`
          : `Not listed on ${notListed.length} configured blocklist check(s). ${lookup.limitationNote}`,
      recommendationCode: null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [],
    };
  }
}
