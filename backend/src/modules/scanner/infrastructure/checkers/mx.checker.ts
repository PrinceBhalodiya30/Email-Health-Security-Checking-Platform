import { Inject, Injectable, Optional } from '@nestjs/common';
import { SsrfGuardService } from '../../../../infrastructure/security/ssrf-guard.service';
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

@Injectable()
export class MxChecker implements DomainChecker {
  readonly checkType = 'MX' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
    @Optional()
    private readonly ssrfGuard?: SsrfGuardService,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    try {
      const records = await this.dnsResolver.resolveMx(context.domain);
      const sorted = [...records].sort((a, b) => a.priority - b.priority);

      if (sorted.length === 0) {
        const implicitMxCandidates = await this.findImplicitMxCandidates(
          context.domain,
        );
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition:
            'At least one valid MX record pointing to a mail host',
          evidence: {
            records: [],
            implicitMxCandidates,
            implicitMxNote:
              implicitMxCandidates.length > 0
                ? 'No MX record was found. Some mail systems fall back to your website address, but that is unreliable.'
                : null,
          },
          source: 'dns-mx',
          observedAt,
          explanation: 'No MX record was found for this name.',
          recommendationCode: 'ADD_MX_RECORDS',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [
            {
              queryName: context.domain,
              recordType: 'MX',
              rcode: 'NODATA',
              answers: [],
              queriedAt: observedAt,
            },
          ],
        };
      }

      const nullMx = sorted.some(
        (r) => r.exchange === '.' || r.exchange === '',
      );
      const detectedMailProvider = this.detectMailProvider(
        sorted.map((r) => r.exchange),
      );
      const hasSingleMx = sorted.length === 1;

      const hostChecks = nullMx
        ? []
        : await Promise.all(
            sorted.slice(0, 3).map(async (r) => ({
              exchange: r.exchange,
              resolves: await this.hostResolves(r.exchange),
              cnameTargets: await this.findCnameTargets(r.exchange),
              privateAddresses: await this.findPrivateAddresses(r.exchange),
            })),
          );
      const unresolvableHosts = hostChecks
        .filter((h) => !h.resolves)
        .map((h) => h.exchange);
      const allHostsUnresolvable =
        hostChecks.length > 0 && unresolvableHosts.length === hostChecks.length;
      const cnameTargets = hostChecks
        .filter((h) => h.cnameTargets.length > 0)
        .map((h) => h.exchange);
      const privateMxTargets = hostChecks
        .filter((h) => h.privateAddresses.length > 0)
        .map((h) => h.exchange);

      const observedValue = sorted
        .map((r) => `${r.priority} ${r.exchange || '.'}`)
        .join(', ');

      let logicalStatus: 'PASS' | 'WARNING' | 'FAIL' = 'PASS';
      if (allHostsUnresolvable) {
        logicalStatus = 'FAIL';
      } else if (
        nullMx ||
        unresolvableHosts.length > 0 ||
        cnameTargets.length > 0 ||
        privateMxTargets.length > 0
      ) {
        logicalStatus = 'WARNING';
      }

      let severity: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW';
      if (allHostsUnresolvable) {
        severity = 'HIGH';
      } else if (
        nullMx ||
        unresolvableHosts.length > 0 ||
        cnameTargets.length > 0 ||
        privateMxTargets.length > 0
      ) {
        severity = 'MEDIUM';
      }

      let explanation = `${sorted.length} MX records found. MX existence confirms routing configuration only, not inbox deliverability.`;
      if (allHostsUnresolvable) {
        explanation = `MX host(s) do not resolve to any A/AAAA address: ${unresolvableHosts.join(', ')}.`;
      } else if (cnameTargets.length > 0) {
        explanation =
          'Your mail server name points to another name, which mail systems may reject.';
      } else if (privateMxTargets.length > 0) {
        explanation =
          'An MX host resolves to a private, loopback, link-local, or reserved address.';
      } else if (unresolvableHosts.length > 0) {
        explanation = `Some MX host(s) failed to resolve (${unresolvableHosts.join(', ')}); mail routing redundancy is degraded.`;
      } else if (nullMx) {
        explanation =
          'Null MX (.) record is published, indicating this domain does not accept inbound mail.';
      } else if (hasSingleMx) {
        explanation =
          'One valid resolvable MX host found. Consider adding a backup MX for redundancy; single load-balanced MX configurations are valid.';
      }

      let recommendationCode: string | null = null;
      if (allHostsUnresolvable || unresolvableHosts.length > 0) {
        recommendationCode = 'FIX_MX_HOST_RESOLUTION';
      } else if (hasSingleMx && !nullMx) {
        recommendationCode = 'ADD_BACKUP_MX';
      }

      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus,
        severity,
        observedValue,
        expectedCondition:
          'Valid MX records configured with resolvable mail hosts (multiple MX hosts recommended for redundancy); MX existence alone does not guarantee inbox delivery',
        evidence: {
          records: sorted,
          nullMx,
          detectedMailProvider,
          hostChecks,
          unresolvableHosts,
          cnameTargets,
          privateMxTargets,
          singleMxResilienceAdvisory: hasSingleMx && !nullMx,
        },
        source: 'dns-mx',
        observedAt,
        explanation,
        recommendationCode,
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [
          {
            queryName: context.domain,
            recordType: 'MX',
            rcode: 'NOERROR',
            answers: sorted,
            queriedAt: observedAt,
          },
        ],
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        const implicitMxCandidates = await this.findImplicitMxCandidates(
          context.domain,
        );
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition: 'At least one valid MX record',
          evidence: {
            records: [],
            implicitMxCandidates,
            implicitMxNote:
              implicitMxCandidates.length > 0
                ? 'No MX record was found. Some mail systems fall back to your website address, but that is unreliable.'
                : null,
          },
          source: 'dns-mx',
          observedAt,
          explanation: 'No MX record was found for this name.',
          recommendationCode: 'ADD_MX_RECORDS',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [
            {
              queryName: context.domain,
              recordType: 'MX',
              rcode: 'NXDOMAIN',
              answers: [],
              queriedAt: observedAt,
            },
          ],
        };
      }

      const reason = getDnsErrorMessage(error);
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'Valid MX records',
        evidence: { error: reason },
        source: 'dns-mx',
        observedAt,
        explanation: 'MX DNS lookup failed due to a resolver error or timeout.',
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }
  }

  private async findImplicitMxCandidates(domain: string): Promise<string[]> {
    const candidates: string[] = [];
    try {
      const a = await this.dnsResolver.resolveA(domain);
      if (a.length > 0) candidates.push(...a.map((ip) => `A ${ip}`));
    } catch {
      // No A address
    }
    try {
      const aaaa = await this.dnsResolver.resolveAaaa(domain);
      if (aaaa.length > 0) candidates.push(...aaaa.map((ip) => `AAAA ${ip}`));
    } catch {
      // No AAAA address
    }
    return candidates;
  }

  private async findCnameTargets(exchange: string): Promise<string[]> {
    if (!exchange || exchange === '.') return [];
    try {
      return await this.dnsResolver.resolveCname(exchange);
    } catch {
      return [];
    }
  }

  private async findPrivateAddresses(exchange: string): Promise<string[]> {
    if (!this.ssrfGuard || !exchange || exchange === '.') return [];
    const addresses: string[] = [];
    const [aResult, aaaaResult] = await Promise.allSettled([
      this.dnsResolver.resolveA(exchange),
      this.dnsResolver.resolveAaaa(exchange),
    ]);
    if (aResult.status === 'fulfilled') {
      for (const address of aResult.value) {
        if (this.ssrfGuard.isBlockedIp(address)) addresses.push(address);
      }
    }
    if (aaaaResult.status === 'fulfilled') {
      for (const address of aaaaResult.value) {
        if (this.ssrfGuard.isBlockedIp(address)) addresses.push(address);
      }
    }
    return [...new Set(addresses)];
  }

  private detectMailProvider(exchanges: string[]): string | null {
    const joined = exchanges.join(' ').toLowerCase();
    if (joined.includes('google.com') || joined.includes('googlemail.com')) {
      return 'Google Workspace';
    }
    if (joined.includes('outlook.com')) {
      return 'Microsoft 365';
    }
    if (joined.includes('zoho.')) {
      return 'Zoho Mail';
    }
    if (joined.includes('protonmail.')) {
      return 'Proton Mail';
    }
    if (joined.includes('mimecast.')) {
      return 'Mimecast';
    }
    return null;
  }

  private async hostResolves(exchange: string): Promise<boolean> {
    if (!exchange || exchange === '.') {
      return false;
    }
    try {
      const a = await this.dnsResolver.resolveA(exchange);
      if (a.length > 0) return true;
    } catch {
      // Fall through to AAAA check
    }
    try {
      const aaaa = await this.dnsResolver.resolveAaaa(exchange);
      return aaaa.length > 0;
    } catch {
      return false;
    }
  }
}
