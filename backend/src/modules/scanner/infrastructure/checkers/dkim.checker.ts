import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { DomainChecker } from '../../domain/checker.interface';
import {
  CheckerContext,
  CheckerResult,
  ObservedDnsRecord,
} from '../../domain/scanner.types';
import {
  DOMAIN_CHECKER_VERSION,
  getDnsErrorMessage,
  isDnsNotFoundError,
} from './checker.constants';

@Injectable()
export class DkimChecker implements DomainChecker {
  readonly checkType = 'DKIM' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
    private readonly configService: ConfigService,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    const rawSelectors = this.configService.get<string>(
      'DKIM_SELECTORS',
      'default,google,selector1,selector2,k1,s1,s2,dkim,mail,zoho',
    );
    const selectors = rawSelectors
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => /^[a-z0-9._-]+$/.test(s))
      .slice(0, 12);

    const selectorOutcomes = await Promise.all(
      selectors.map((selector) =>
        this.lookupSelector(selector, context.domain),
      ),
    );

    const foundSelectors: Array<{
      selector: string;
      record: string;
      validKey: boolean;
    }> = [];
    const dnsRecords: ObservedDnsRecord[] = [];
    let transientErrorCount = 0;
    let lastError: string | null = null;

    for (const outcome of selectorOutcomes) {
      if (outcome.dnsRecord) {
        dnsRecords.push(outcome.dnsRecord);
      }
      if (outcome.found) {
        foundSelectors.push(outcome.found);
      }
      if (outcome.transientError) {
        transientErrorCount += 1;
        lastError = outcome.transientError;
      }
    }

    if (foundSelectors.length === 0) {
      if (transientErrorCount === selectors.length && selectors.length > 0) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'ERROR',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'DKIM public key record for active selector(s)',
          evidence: { checkedSelectors: selectors, error: lastError },
          source: 'dns-txt-dkim',
          observedAt,
          explanation:
            'DKIM selector lookups failed due to DNS resolver errors.',
          recommendationCode: null,
          errorReason: lastError,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords,
        };
      }

      // Selector discovery is inherently incomplete: never mark missing guessed selectors as FAIL
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'NOT_ASSESSED',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          'Valid DKIM public key published at active selector._domainkey.domain',
        evidence: {
          checkedSelectors: selectors,
          note: 'DKIM selectors are domain/provider-specific; absence of common selectors does not prove DKIM is missing.',
        },
        source: 'dns-txt-dkim',
        observedAt,
        explanation: `No DKIM records matched common selectors (${selectors.join(', ')}). Selector discovery is incomplete without knowing your sender's exact selector.`,
        recommendationCode: 'VERIFY_DKIM_SELECTOR',
        errorReason:
          'No matching DKIM selector discovered from common selector list',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords,
      };
    }

    const validFound = foundSelectors.filter((f) => f.validKey);
    const hasRevokedOnly = validFound.length === 0;

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: hasRevokedOnly ? 'WARNING' : 'PASS',
      severity: hasRevokedOnly ? 'MEDIUM' : 'LOW',
      observedValue: foundSelectors.map((f) => f.selector).join(', '),
      expectedCondition: 'Valid non-empty DKIM public key (p=...)',
      evidence: {
        checkedSelectors: selectors,
        foundSelectors: foundSelectors.map((f) => ({
          selector: f.selector,
          validKey: f.validKey,
        })),
      },
      source: 'dns-txt-dkim',
      observedAt,
      explanation: hasRevokedOnly
        ? 'DKIM selector record(s) found, but the public key appears empty/revoked (p=).'
        : `Valid DKIM public key record found for selector(s): ${validFound.map((f) => f.selector).join(', ')}.`,
      recommendationCode: hasRevokedOnly ? 'ROTATE_DKIM_KEY' : null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords,
    };
  }

  private async lookupSelector(
    selector: string,
    domain: string,
  ): Promise<{
    dnsRecord: ObservedDnsRecord | null;
    found: { selector: string; record: string; validKey: boolean } | null;
    transientError: string | null;
  }> {
    const fqdn = `${selector}._domainkey.${domain}`;
    try {
      const txtRows = await this.dnsResolver.resolveTxt(fqdn);
      const joined = txtRows
        .map((c) => c.join(''))
        .join(' ')
        .trim();
      const dnsRecord: ObservedDnsRecord = {
        queryName: fqdn,
        recordType: 'TXT',
        rcode: 'NOERROR',
        answers: [joined],
        queriedAt: new Date(),
      };

      if (joined.length === 0) {
        return { dnsRecord, found: null, transientError: null };
      }

      const hasPublicKey = /p=[A-Za-z0-9+/=]+/.test(joined);
      const revokedKey = /(?:^|;\s*)p=\s*(?:;|$)/.test(joined);
      return {
        dnsRecord,
        found: {
          selector,
          record: joined,
          validKey: hasPublicKey && !revokedKey,
        },
        transientError: null,
      };
    } catch (error) {
      return {
        dnsRecord: null,
        found: null,
        transientError: isDnsNotFoundError(error)
          ? null
          : getDnsErrorMessage(error),
      };
    }
  }
}
