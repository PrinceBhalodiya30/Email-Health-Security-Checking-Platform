import { Inject, Injectable } from '@nestjs/common';
import { DomainChecker } from '../../domain/checker.interface';
import {
  DNSSEC_PROVIDER,
  DnssecProvider,
} from '../../domain/dnssec-provider.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import { DOMAIN_CHECKER_VERSION } from './checker.constants';

@Injectable()
export class DnssecChecker implements DomainChecker {
  readonly checkType = 'DNSSEC' as const;

  constructor(
    @Inject(DNSSEC_PROVIDER)
    private readonly dnssecProvider: DnssecProvider,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const res = await this.dnssecProvider.checkDnssec(context.domain);

    if (res.status === 'UNCONFIGURED' || res.status === 'INDETERMINATE') {
      const indeterminate =
        res.status === 'INDETERMINATE'
          ? "We couldn't check DNSSEC for this domain right now."
          : (res.reason ??
            'DNSSEC validation status could not be determined by the configured resolver.');
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'NOT_ASSESSED',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          'DNSSEC signed and validated (AD=true) by a validating resolver',
        evidence: { status: res.status, adFlag: res.adFlag },
        source: res.source,
        observedAt: res.observedAt,
        explanation: indeterminate,
        recommendationCode: null,
        errorReason: res.reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    if (res.status === 'ERROR') {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'DNSSEC validation check completes',
        evidence: { status: res.status, error: res.reason },
        source: res.source,
        observedAt: res.observedAt,
        explanation: 'DNSSEC validation lookup encountered a technical error.',
        recommendationCode: null,
        errorReason: res.reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    if (res.status === 'BOGUS') {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'FAIL',
        severity: 'HIGH',
        observedValue: 'BOGUS (AD=false, SERVFAIL)',
        expectedCondition: 'Valid DNSSEC signature chain',
        evidence: { status: res.status, adFlag: res.adFlag },
        source: res.source,
        observedAt: res.observedAt,
        explanation: 'DNSSEC is signed but broken.',
        recommendationCode: 'FIX_DNSSEC_CHAIN',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    if (res.status === 'INSECURE') {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'WARNING',
        severity: 'LOW',
        observedValue: 'unsigned (AD=false)',
        expectedCondition: 'DNSSEC enabled (AD=true)',
        evidence: { status: res.status, adFlag: res.adFlag },
        source: res.source,
        observedAt: res.observedAt,
        explanation:
          'Domain is not DNSSEC-signed (validating resolver returned AD=false).',
        recommendationCode: 'ENABLE_DNSSEC',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: 'PASS',
      severity: 'LOW',
      observedValue: 'signed & validated (AD=true)',
      expectedCondition: 'DNSSEC enabled and validated (AD=true)',
      evidence: { status: res.status, adFlag: res.adFlag },
      source: res.source,
      observedAt: res.observedAt,
      explanation:
        'DNSSEC is enabled and validated by the configured DoH resolver.',
      recommendationCode: null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [],
    };
  }
}
