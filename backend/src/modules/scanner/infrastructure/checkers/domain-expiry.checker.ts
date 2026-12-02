import { Inject, Injectable } from '@nestjs/common';
import { DomainChecker } from '../../domain/checker.interface';
import {
  RDAP_PROVIDER,
  RdapProvider,
} from '../../domain/rdap-provider.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import { DOMAIN_CHECKER_VERSION } from './checker.constants';

@Injectable()
export class DomainExpiryChecker implements DomainChecker {
  readonly checkType = 'DOMAIN_EXPIRY' as const;

  constructor(
    @Inject(RDAP_PROVIDER)
    private readonly rdapProvider: RdapProvider,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const rdap = await this.rdapProvider.lookupDomain(context.domain);

    if (
      rdap.status === 'UNSUPPORTED' ||
      rdap.status === 'REDACTED' ||
      rdap.status === 'NOT_FOUND'
    ) {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'NOT_ASSESSED',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          'Domain expiry date > 30 days in the future via RDAP',
        evidence: {
          rdapStatus: rdap.status,
          registrar: rdap.registrar,
          domainStatus: rdap.domainStatus,
        },
        source: rdap.source,
        observedAt: rdap.observedAt,
        explanation:
          rdap.reason ??
          'Domain expiration date could not be determined from RDAP.',
        recommendationCode: null,
        errorReason: rdap.reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    if (
      rdap.status === 'UNAVAILABLE' ||
      rdap.status === 'ERROR' ||
      !rdap.expiresAt
    ) {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'RDAP lookup completes reliably',
        evidence: { rdapStatus: rdap.status, error: rdap.reason },
        source: rdap.source,
        observedAt: rdap.observedAt,
        explanation: `RDAP lookup failed (${rdap.reason ?? rdap.status}); domain expiry could not be checked.`,
        recommendationCode: null,
        errorReason: rdap.reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const expiryDate = new Date(rdap.expiresAt);
    if (Number.isNaN(expiryDate.getTime())) {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: rdap.expiresAt,
        expectedCondition: 'Valid ISO expiry date from RDAP',
        evidence: { rawExpiresAt: rdap.expiresAt },
        source: rdap.source,
        observedAt: rdap.observedAt,
        explanation: 'RDAP returned an unparseable expiration timestamp.',
        recommendationCode: null,
        errorReason: 'Invalid RDAP date format',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const daysRemaining = Math.floor(
      (expiryDate.getTime() - Date.now()) / (24 * 3600 * 1000),
    );

    if (daysRemaining <= 0) {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'FAIL',
        severity: 'CRITICAL',
        observedValue: expiryDate.toISOString(),
        expectedCondition: 'Domain registration valid (> 30 days remaining)',
        evidence: {
          expiresAt: expiryDate.toISOString(),
          daysRemaining,
          registrar: rdap.registrar,
        },
        source: rdap.source,
        observedAt: rdap.observedAt,
        explanation: 'RDAP indicates this domain registration has expired.',
        recommendationCode: 'RENEW_DOMAIN_IMMEDIATELY',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    if (daysRemaining <= 30) {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'WARNING',
        severity: 'HIGH',
        observedValue: expiryDate.toISOString(),
        expectedCondition: 'Domain expiry > 30 days remaining',
        evidence: {
          expiresAt: expiryDate.toISOString(),
          daysRemaining,
          registrar: rdap.registrar,
        },
        source: rdap.source,
        observedAt: rdap.observedAt,
        explanation: `Domain expires in ${daysRemaining} day(s). Enable auto-renewal to prevent email outage.`,
        recommendationCode: 'RENEW_DOMAIN_SOON',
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
      observedValue: expiryDate.toISOString(),
      expectedCondition: 'Domain expiry > 30 days remaining',
      evidence: {
        expiresAt: expiryDate.toISOString(),
        daysRemaining,
        registrar: rdap.registrar,
      },
      source: rdap.source,
      observedAt: rdap.observedAt,
      explanation: `Domain registration is valid (${daysRemaining} days remaining).`,
      recommendationCode: null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [],
    };
  }
}
