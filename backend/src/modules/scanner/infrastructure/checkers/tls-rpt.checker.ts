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
export class TlsRptChecker implements DomainChecker {
  readonly checkType = 'TLS_RPT' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  private async checkMxPresence(
    domain: string,
    observedAt: Date,
  ): Promise<{ hasMx: boolean; errorResult?: CheckerResult }> {
    try {
      const mx = await this.dnsResolver.resolveMx(domain);
      return {
        hasMx: mx.some((r) => Boolean(r.exchange) && r.exchange !== '.'),
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        return { hasMx: false };
      }
      const reason = getDnsErrorMessage(error);
      return {
        hasMx: false,
        errorResult: {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'ERROR',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'Valid v=TLSRPTv1 TXT record at _smtp._tls',
          evidence: { error: reason },
          source: 'dns-txt-tls-rpt',
          observedAt,
          explanation:
            'TLS-RPT check failed because MX DNS lookup failed due to a resolver error or timeout.',
          recommendationCode: null,
          errorReason: reason,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [],
        },
      };
    }
  }

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    const mxCheck = await this.checkMxPresence(context.domain, observedAt);
    if (mxCheck.errorResult) {
      return mxCheck.errorResult;
    }

    if (!mxCheck.hasMx) {
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'NOT_ASSESSED',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'Valid v=TLSRPTv1 TXT record at _smtp._tls',
        evidence: {
          limitation:
            'No MX records exist for this domain; TLS-RPT check not applicable.',
        },
        source: 'dns-txt-tls-rpt',
        observedAt,
        explanation:
          'No MX records exist for this domain; TLS-RPT check skipped.',
        recommendationCode: null,
        errorReason: 'No MX records exist for this domain',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const queryName = `_smtp._tls.${context.domain}`;

    try {
      const rows = await this.dnsResolver.resolveTxt(queryName);
      const strings = rows.map((c) => c.join(''));
      const matchingRecords = strings.filter((s) =>
        /^v=TLSRPTv1(\s*;|$)/i.test(s.trim()),
      );
      const otherTxtRecordCount = strings.length - matchingRecords.length;
      const tlsRpt = matchingRecords[0];

      if (!tlsRpt) {
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'WARNING',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'Valid v=TLSRPTv1 TXT record at _smtp._tls',
          evidence: {
            records: [],
            ...(otherTxtRecordCount > 0 ? { otherTxtRecordCount } : {}),
          },
          source: 'dns-txt-tls-rpt',
          observedAt,
          explanation: 'No TLS-RPT (v=TLSRPTv1) record found.',
          recommendationCode: 'ADD_TLS_RPT',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [
            {
              queryName,
              recordType: 'TXT',
              rcode: 'NOERROR',
              answers: matchingRecords,
              queriedAt: observedAt,
            },
          ],
        };
      }

      const ruaMatch = /\brua=([^;\s]+)/i.exec(tlsRpt);
      const ruaRaw = ruaMatch ? ruaMatch[1] : null;
      const validRua =
        ruaRaw
          ?.split(',')
          .every((u) =>
            /^(mailto:[^\s@]+@[^\s@]+|https:\/\/\S+)$/i.test(u.trim()),
          ) ?? false;

      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: validRua ? 'PASS' : 'FAIL',
        severity: validRua ? 'LOW' : 'MEDIUM',
        observedValue: tlsRpt.trim(),
        expectedCondition: 'v=TLSRPTv1 with valid mailto: or https:// rua= URI',
        evidence: {
          record: tlsRpt.trim(),
          rua: ruaRaw,
          validRua,
          ...(otherTxtRecordCount > 0 ? { otherTxtRecordCount } : {}),
        },
        source: 'dns-txt-tls-rpt',
        observedAt,
        explanation: validRua
          ? 'Valid TLS-RPT record syntax found (record presence does not verify report delivery).'
          : 'TLS-RPT record is missing a valid rua= reporting URI.',
        recommendationCode: validRua ? null : 'FIX_TLS_RPT_SYNTAX',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [
          {
            queryName,
            recordType: 'TXT',
            rcode: 'NOERROR',
            answers: [tlsRpt.trim()],
            queriedAt: observedAt,
          },
        ],
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'WARNING',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'Valid v=TLSRPTv1 TXT record at _smtp._tls',
          evidence: {},
          source: 'dns-txt-tls-rpt',
          observedAt,
          explanation: 'No TLS-RPT record exists at _smtp._tls.',
          recommendationCode: 'ADD_TLS_RPT',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [],
        };
      }

      const reason = getDnsErrorMessage(error);
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'Valid TLS-RPT record',
        evidence: { error: reason },
        source: 'dns-txt-tls-rpt',
        observedAt,
        explanation: 'TLS-RPT DNS lookup failed due to a resolver error.',
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }
  }
}
