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
export class DmarcChecker implements DomainChecker {
  readonly checkType = 'DMARC' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    const queryName = `_dmarc.${context.domain}`;

    try {
      const txtRows = await this.dnsResolver.resolveTxt(queryName);
      const txtStrings = txtRows.map((c) => c.join(''));
      const dmarcRecords = txtStrings.filter((s) =>
        /^v=DMARC1(\s*;|$)/i.test(s.trim()),
      );

      const dnsRecord = {
        queryName,
        recordType: 'TXT',
        rcode: 'NOERROR',
        answers: txtStrings,
        queriedAt: observedAt,
      };

      if (dmarcRecords.length === 0) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition:
            'Exactly one valid v=DMARC1 record with p=quarantine or p=reject',
          evidence: { dmarcRecords: [] },
          source: 'dns-txt-dmarc',
          observedAt,
          explanation: 'No DMARC record found at _dmarc.',
          recommendationCode: 'ADD_DMARC_RECORD',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      if (dmarcRecords.length > 1) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: dmarcRecords.join(' | '),
          expectedCondition: 'Only one DMARC record (RFC 7489)',
          evidence: { dmarcRecords },
          source: 'dns-txt-dmarc',
          observedAt,
          explanation: `Multiple DMARC records (${dmarcRecords.length}) found; receivers ignore DMARC when multiple records exist.`,
          recommendationCode: 'DEDUPLICATE_DMARC_RECORD',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      const raw = dmarcRecords[0].trim();
      const tags = this.parseTags(raw);
      const policy = tags.p?.toLowerCase();

      if (!policy || !['none', 'quarantine', 'reject'].includes(policy)) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: raw,
          expectedCondition: 'Valid DMARC p= tag (none, quarantine, or reject)',
          evidence: { raw, tags },
          source: 'dns-txt-dmarc',
          observedAt,
          explanation:
            'DMARC record is malformed or missing a valid p= policy tag.',
          recommendationCode: 'FIX_DMARC_SYNTAX',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      if (policy === 'none') {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'WARNING',
          severity: 'MEDIUM',
          observedValue: raw,
          expectedCondition:
            'DMARC policy p=quarantine or p=reject for spoofing enforcement',
          evidence: { raw, tags, policy, enforced: false },
          source: 'dns-txt-dmarc',
          observedAt,
          explanation:
            'DMARC is configured in monitoring-only mode (p=none). Unauthenticated spoofed emails are not blocked.',
          recommendationCode: 'ENFORCE_DMARC_POLICY',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'PASS',
        severity: 'LOW',
        observedValue: raw,
        expectedCondition:
          'DMARC enforcement policy (p=quarantine or p=reject)',
        evidence: { raw, tags, policy, enforced: true },
        source: 'dns-txt-dmarc',
        observedAt,
        explanation: `DMARC enforcement is active with policy p=${policy}.`,
        recommendationCode: tags.rua ? null : 'ADD_DMARC_RUA',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [dnsRecord],
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition: 'Valid v=DMARC1 record',
          evidence: { dmarcRecords: [] },
          source: 'dns-txt-dmarc',
          observedAt,
          explanation: 'No DMARC record exists at _dmarc.',
          recommendationCode: 'ADD_DMARC_RECORD',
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
        expectedCondition: 'Valid DMARC record',
        evidence: { error: reason },
        source: 'dns-txt-dmarc',
        observedAt,
        explanation:
          'DMARC DNS lookup failed due to a resolver error or timeout.',
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }
  }

  private parseTags(raw: string): Record<string, string> {
    const result: Record<string, string> = {};
    for (const part of raw.split(';')) {
      const idx = part.indexOf('=');
      if (idx > 0) {
        const key = part.slice(0, idx).trim().toLowerCase();
        const val = part.slice(idx + 1).trim();
        result[key] = val;
      }
    }
    return result;
  }
}
