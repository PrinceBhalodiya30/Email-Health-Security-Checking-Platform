import { Inject, Injectable } from '@nestjs/common';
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
    const parts = domain.split('.');
    if (parts.length < 2) {
      return [];
    }
    const sld = parts[0];
    const tld = parts.slice(1).join('.');
    const list: Array<{ candidate: string; kind: string }> = [];

    // 1. Plural/typo s-suffix or doubled-char
    if (sld.length >= 3) {
      list.push(
        { candidate: `${sld}s.${tld}`, kind: 'TYPO' },
        { candidate: `${sld.slice(0, -1)}.${tld}`, kind: 'TYPO' },
      );
    }
    // 2. Hyphenated / homoglyph-like ASCII substitution (o -> 0, l -> 1)
    if (sld.includes('o')) {
      list.push({
        candidate: `${sld.replace('o', '0')}.${tld}`,
        kind: 'HOMOGLYPH',
      });
    }
    if (sld.includes('l')) {
      list.push({
        candidate: `${sld.replace('l', '1')}.${tld}`,
        kind: 'HOMOGLYPH',
      });
    }
    // 3. Common TLD swap
    if (tld === 'com') {
      list.push(
        { candidate: `${sld}.co`, kind: 'TLD_SWAP' },
        { candidate: `${sld}.net`, kind: 'TLD_SWAP' },
      );
    } else {
      list.push({ candidate: `${sld}.com`, kind: 'TLD_SWAP' });
    }

    const seen = new Set<string>([domain]);
    const unique: Array<{ candidate: string; kind: string }> = [];
    for (const item of list) {
      if (!seen.has(item.candidate)) {
        seen.add(item.candidate);
        unique.push(item);
      }
      if (unique.length >= MAX_LOOKALIKE_CANDIDATES) {
        break;
      }
    }
    return unique;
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
