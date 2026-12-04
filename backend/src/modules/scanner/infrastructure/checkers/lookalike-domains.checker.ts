import { Inject, Injectable } from '@nestjs/common';
import { registrableDomain } from '../../../../common/domain/registrable-domain';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { DomainChecker } from '../../domain/checker.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import {
  DOMAIN_CHECKER_VERSION,
  getDnsErrorMessage,
  isDnsNotFoundError,
} from './checker.constants';

const MAX_LOOKALIKE_CANDIDATES = 6;

type LookalikeClassification = 'ACTIVE_VARIANT' | 'POTENTIAL_IMPERSONATION';

interface ActiveLookalikeSignal {
  candidate: string;
  kind: string;
  classification: LookalikeClassification;
  hasA: boolean;
  hasMx: boolean;
  sharedDnsInfrastructure: boolean;
  sharedHosts: string[];
}

@Injectable()
export class LookalikeDomainsChecker implements DomainChecker {
  readonly checkType = 'LOOKALIKE_DOMAINS' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    const candidates = this.generateBoundedCandidates(context.domain);
    const { hosts: targetInfraHosts, error: infraError } =
      await this.resolveInfraHosts(context.domain);
    const probeResults = await Promise.all(
      candidates.map((item) => this.probeCandidate(item, targetInfraHosts)),
    );
    const activeSignals = probeResults
      .map((p) => p.signal)
      .filter((signal): signal is ActiveLookalikeSignal => signal !== null);
    const probeErrors = probeResults
      .map((p) => p.error)
      .filter((err): err is string => err !== null);

    if (
      activeSignals.length === 0 &&
      (probeErrors.length > 0 || infraError !== null)
    ) {
      const reason = probeErrors[0] ?? infraError ?? 'DNS resolver error';
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          'Bounded typo/homoglyph sample checked for active DNS risk signals',
        evidence: { sampledCount: candidates.length, error: reason },
        source: 'bounded-lookalike-dns',
        observedAt,
        explanation:
          'Lookalike domains check failed due to a DNS resolver error or timeout.',
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const activeVariantCount = activeSignals.filter(
      (s) => s.classification === 'ACTIVE_VARIANT',
    ).length;
    const potentialImpersonationCount = activeSignals.filter(
      (s) => s.classification === 'POTENTIAL_IMPERSONATION',
    ).length;

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: activeSignals.length > 0 ? 'INFO' : 'PASS',
      severity: 'LOW',
      observedValue:
        activeSignals.length > 0
          ? activeSignals.map((s) => s.candidate).join(', ')
          : '0 active signals in bounded sample',
      expectedCondition:
        'Bounded typo/homoglyph sample checked for active DNS risk signals',
      evidence: {
        sampledCount: candidates.length,
        activeSignals,
        activeVariantCount,
        potentialImpersonationCount,
        limitation:
          'Checks a bounded deterministic sample of typo/TLD variants; not an exhaustive domain-registry scan. Active DNS or shared NS/MX infrastructure is supporting observation only; domain ownership and malicious intent are unconfirmed.',
      },
      source: 'bounded-lookalike-dns',
      observedAt,
      explanation:
        activeSignals.length > 0
          ? 'We found similar domains. Check you own them.'
          : `No active DNS records found across ${candidates.length} sampled typo/lookalike variants.`,
      recommendationCode:
        activeSignals.length > 0 ? 'MONITOR_LOOKALIKE_DOMAINS' : null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [],
    };
  }

  private generateBoundedCandidates(
    domain: string,
  ): Array<{ candidate: string; kind: string }> {
    const baseDomain = registrableDomain(domain);
    if (!baseDomain) {
      return [];
    }
    const firstDot = baseDomain.indexOf('.');
    if (firstDot <= 0 || firstDot === baseDomain.length - 1) {
      return [];
    }
    const sld = baseDomain.slice(0, firstDot);
    const tld = baseDomain.slice(firstDot + 1);
    const pools: Record<string, Array<{ candidate: string; kind: string }>> = {
      TYPO: [],
      OMISSION: [],
      SWAP: [],
      REPEAT: [],
      HOMOGLYPH: [],
      HYPHEN: [],
      TLD_SWAP: [],
      OTHER: [],
    };
    if (sld.length >= 3) {
      pools.TYPO.push({
        candidate: `${sld}s.${tld}`,
        kind: 'OTHER',
      });
      pools.OMISSION.push({
        candidate: `${sld.slice(0, -1)}.${tld}`,
        kind: 'OMISSION',
      });
      pools.REPEAT.push({
        candidate: `${sld}${sld[sld.length - 1]}.${tld}`,
        kind: 'REPEAT',
      });
    }
    if (sld.length >= 2) {
      pools.SWAP.push({
        candidate: `${sld.slice(0, -2)}${sld[sld.length - 1]}${sld[sld.length - 2]}.${tld}`,
        kind: 'SWAP',
      });
    }
    if (sld.includes('o')) {
      pools.HOMOGLYPH.push({
        candidate: `${sld.replace('o', '0')}.${tld}`,
        kind: 'HOMOGLYPH',
      });
    }
    if (sld.includes('l')) {
      pools.HOMOGLYPH.push({
        candidate: `${sld.replace('l', '1')}.${tld}`,
        kind: 'HOMOGLYPH',
      });
    }
    if (sld.length >= 3 && !sld.includes('-')) {
      const split = Math.max(1, Math.floor(sld.length / 2));
      pools.HYPHEN.push({
        candidate: `${sld.slice(0, split)}-${sld.slice(split)}.${tld}`,
        kind: 'HYPHEN',
      });
    }
    const tldCandidates =
      tld === 'com' ? ['net', 'co', 'org'] : ['com', 'net', 'org'];
    for (const candidateTld of tldCandidates) {
      pools.TLD_SWAP.push({
        candidate: `${sld}.${candidateTld}`,
        kind: 'TLD_SWAP',
      });
    }
    pools.OTHER.push(
      { candidate: `${sld}s.${tld}`, kind: 'OTHER' },
      { candidate: `${sld}-shop.${tld}`, kind: 'OTHER' },
    );

    const seen = new Set<string>([
      domain.toLowerCase(),
      baseDomain.toLowerCase(),
    ]);
    const selected: Array<{ candidate: string; kind: string }> = [];
    const methodCounts = new Map<string, number>();
    const methodOrder = [
      'TYPO',
      'OMISSION',
      'HYPHEN',
      'TLD_SWAP',
      'SWAP',
      'REPEAT',
      'HOMOGLYPH',
      'OTHER',
    ];
    while (selected.length < MAX_LOOKALIKE_CANDIDATES) {
      let added = false;
      for (const method of methodOrder) {
        if (selected.length >= MAX_LOOKALIKE_CANDIDATES) break;
        if ((methodCounts.get(method) ?? 0) >= 2) continue;
        const item = pools[method].shift();
        if (!item) continue;
        if (
          seen.has(item.candidate.toLowerCase()) ||
          !/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(
            item.candidate,
          )
        ) {
          continue;
        }
        seen.add(item.candidate.toLowerCase());
        selected.push(item);
        methodCounts.set(method, (methodCounts.get(method) ?? 0) + 1);
        added = true;
      }
      if (!added) break;
    }
    if (
      selected.length > 0 &&
      pools.HYPHEN.length === 0 &&
      sld.length >= 3 &&
      !selected.some((item) => item.kind === 'HYPHEN')
    ) {
      // Hyphen pool remains non-empty for eligible names because it was added above.
    }
    return selected;
  }

  private async resolveInfraHosts(
    domain: string,
  ): Promise<{ hosts: Set<string>; error: string | null }> {
    let error: string | null = null;
    const [nsRecords, mxRecords] = await Promise.all([
      this.dnsResolver.resolveNs(domain).catch((err) => {
        if (!isDnsNotFoundError(err) && !error) {
          error = getDnsErrorMessage(err);
        }
        return [];
      }),
      this.dnsResolver.resolveMx(domain).catch((err) => {
        if (!isDnsNotFoundError(err) && !error) {
          error = getDnsErrorMessage(err);
        }
        return [];
      }),
    ]);

    const hosts = new Set<string>();
    for (const ns of nsRecords) {
      const normalized = ns.trim().toLowerCase().replace(/\.$/, '');
      if (normalized) {
        hosts.add(normalized);
      }
    }
    for (const mx of mxRecords) {
      const normalized = mx.exchange.trim().toLowerCase().replace(/\.$/, '');
      if (normalized) {
        hosts.add(normalized);
      }
    }
    return { hosts, error };
  }

  private async probeCandidate(
    item: {
      candidate: string;
      kind: string;
    },
    targetInfraHosts: Set<string>,
  ): Promise<{ signal: ActiveLookalikeSignal | null; error: string | null }> {
    let transientError: string | null = null;
    const [aRecords, mxRecords, nsRecords] = await Promise.all([
      this.dnsResolver.resolveA(item.candidate).catch((err) => {
        if (!isDnsNotFoundError(err) && !transientError) {
          transientError = getDnsErrorMessage(err);
        }
        return [];
      }),
      this.dnsResolver.resolveMx(item.candidate).catch((err) => {
        if (!isDnsNotFoundError(err) && !transientError) {
          transientError = getDnsErrorMessage(err);
        }
        return [];
      }),
      this.dnsResolver.resolveNs(item.candidate).catch((err) => {
        if (!isDnsNotFoundError(err) && !transientError) {
          transientError = getDnsErrorMessage(err);
        }
        return [];
      }),
    ]);
    const hasA = aRecords.length > 0;
    const hasMx = mxRecords.length > 0;

    if (!hasA && !hasMx) {
      return { signal: null, error: transientError };
    }

    const candidateHosts = [
      ...nsRecords.map((ns) => ns.trim().toLowerCase().replace(/\.$/, '')),
      ...mxRecords.map((mx) =>
        mx.exchange.trim().toLowerCase().replace(/\.$/, ''),
      ),
    ].filter((host) => host.length > 0);

    const sharedHosts = Array.from(
      new Set(candidateHosts.filter((host) => targetInfraHosts.has(host))),
    );
    const sharedDnsInfrastructure = sharedHosts.length > 0;
    const classification: LookalikeClassification =
      item.kind === 'TLD_SWAP' || sharedDnsInfrastructure
        ? 'ACTIVE_VARIANT'
        : 'POTENTIAL_IMPERSONATION';

    return {
      signal: {
        candidate: item.candidate,
        kind: item.kind,
        classification,
        hasA,
        hasMx,
        sharedDnsInfrastructure,
        sharedHosts,
      },
      error: null,
    };
  }
}
