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

@Injectable()
export class MxChecker implements DomainChecker {
  readonly checkType = 'MX' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    try {
      const records = await this.dnsResolver.resolveMx(context.domain);
      const sorted = [...records].sort((a, b) => a.priority - b.priority);

      if (sorted.length === 0) {
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition:
            'At least one valid MX record pointing to a mail host',
          evidence: { records: [] },
          source: 'dns-mx',
          observedAt,
          explanation: 'No MX records were found for this domain.',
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
            })),
          );
      const unresolvableHosts = hostChecks
        .filter((h) => !h.resolves)
        .map((h) => h.exchange);
      const allHostsUnresolvable =
        hostChecks.length > 0 && unresolvableHosts.length === hostChecks.length;

      const observedValue = sorted
        .map((r) => `${r.priority} ${r.exchange || '.'}`)
        .join(', ');

      let logicalStatus: 'PASS' | 'WARNING' | 'FAIL' = 'PASS';
      if (allHostsUnresolvable) {
        logicalStatus = 'FAIL';
      } else if (nullMx || unresolvableHosts.length > 0) {
        logicalStatus = 'WARNING';
      }

      let severity: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW';
      if (allHostsUnresolvable) {
        severity = 'HIGH';
      } else if (nullMx || unresolvableHosts.length > 0) {
        severity = 'MEDIUM';
      }

      let explanation = `${sorted.length} MX records found. MX existence confirms routing configuration only, not inbox deliverability.`;
      if (allHostsUnresolvable) {
        explanation = `MX host(s) do not resolve to any A/AAAA address: ${unresolvableHosts.join(', ')}.`;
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
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition: 'At least one valid MX record',
          evidence: { records: [] },
          source: 'dns-mx',
          observedAt,
          explanation: 'No MX records exist for this domain.',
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
