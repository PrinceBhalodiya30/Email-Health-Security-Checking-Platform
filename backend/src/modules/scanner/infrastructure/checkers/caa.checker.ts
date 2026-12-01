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
export class CaaChecker implements DomainChecker {
  readonly checkType = 'CAA' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    try {
      const records = await this.dnsResolver.resolveCaa(context.domain);
      if (records.length === 0) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'WARNING',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'CAA record(s) restricting certificate issuance',
          evidence: { records: [] },
          source: 'dns-caa',
          observedAt,
          explanation:
            'No CAA records found; any publicly trusted CA may issue certificates for this domain.',
          recommendationCode: 'ADD_CAA_RECORDS',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [
            {
              queryName: context.domain,
              recordType: 'CAA',
              rcode: 'NODATA',
              answers: [],
              queriedAt: observedAt,
            },
          ],
        };
      }

      const issuers = records
        .map((r) => r.issue || r.issuewild)
        .filter((v): v is string => typeof v === 'string');

      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'PASS',
        severity: 'LOW',
        observedValue: issuers.join(', ') || `${records.length} CAA record(s)`,
        expectedCondition: 'CAA records restricting certificate issuance',
        evidence: { records, issuers },
        source: 'dns-caa',
        observedAt,
        explanation: `Found ${records.length} CAA record(s) specifying authorised certificate issuer policies.`,
        recommendationCode: null,
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [
          {
            queryName: context.domain,
            recordType: 'CAA',
            rcode: 'NOERROR',
            answers: records,
            queriedAt: observedAt,
          },
        ],
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'WARNING',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'CAA record(s) restricting certificate issuance',
          evidence: { records: [] },
          source: 'dns-caa',
          observedAt,
          explanation: 'No CAA records exist for this domain.',
          recommendationCode: 'ADD_CAA_RECORDS',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [],
        };
      }

      const reason = getDnsErrorMessage(error);
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'CAA record lookup completes',
        evidence: { error: reason },
        source: 'dns-caa',
        observedAt,
        explanation: 'CAA DNS lookup failed due to a resolver error.',
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }
  }
}
