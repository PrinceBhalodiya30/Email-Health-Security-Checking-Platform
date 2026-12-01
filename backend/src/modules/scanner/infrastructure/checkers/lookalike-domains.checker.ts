import { Inject, Injectable } from '@nestjs/common';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { DomainChecker } from '../../domain/checker.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import { DOMAIN_CHECKER_VERSION } from './checker.constants';

const MAX_LOOKALIKE_CANDIDATES = 6;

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
    const probeResults = await Promise.all(
      candidates.map((item) => this.probeCandidate(item)),
    );
    const activeSignals = probeResults.filter(
      (signal): signal is NonNullable<typeof signal> => signal !== null,
    );

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: activeSignals.length > 0 ? 'WARNING' : 'PASS',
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
        limitation:
          'Checks a bounded deterministic sample of typo/TLD variants; not an exhaustive domain-registry scan. Active DNS does not prove malicious intent.',
      },
      source: 'bounded-lookalike-dns',
      observedAt,
      explanation:
        activeSignals.length > 0
          ? `Detected ${activeSignals.length} lookalike domain(s) with active DNS records in the sampled variants (potential brand-impersonation risk signal).`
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

  private async probeCandidate(item: {
    candidate: string;
    kind: string;
  }): Promise<{
    candidate: string;
    kind: string;
    hasA: boolean;
    hasMx: boolean;
  } | null> {
    const [aRecords, mxRecords] = await Promise.all([
      this.dnsResolver.resolveA(item.candidate).catch(() => []),
      this.dnsResolver.resolveMx(item.candidate).catch(() => []),
    ]);
    const hasA = aRecords.length > 0;
    const hasMx = mxRecords.length > 0;

    if (!hasA && !hasMx) {
      return null;
    }

    return {
      candidate: item.candidate,
      kind: item.kind,
      hasA,
      hasMx,
    };
  }
}
