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

const MAX_DKIM_SELECTORS = 20;
const MAX_SPF_INCLUDE_DEPTH = 6;
const MAX_SPF_INCLUDE_LOOKUPS = 15;

const SPF_SENDER_SELECTOR_MAP: Array<{
  platform: string;
  pattern: RegExp;
  selectors: string[];
}> = [
  {
    platform: 'Shopify',
    pattern: /shopify/i,
    selectors: ['dkim', 's1', 's2', 'shopify'],
  },
  {
    platform: 'Klaviyo',
    pattern: /klaviyo/i,
    selectors: ['kl', 'kl2', 'k1', 'k2', 's1', 's2'],
  },
  {
    platform: 'SendGrid',
    pattern: /sendgrid/i,
    selectors: ['s1', 's2', 'smtpapi'],
  },
  {
    platform: 'Mailchimp',
    pattern: /mcsv\.net|rsgsv\.net|mcdlv\.net|mailchimp/i,
    selectors: ['k1', 'k2', 'k3'],
  },
  {
    platform: 'Microsoft 365',
    pattern: /protection\.outlook\.com|outlook\.com/i,
    selectors: ['selector1', 'selector2'],
  },
  {
    platform: 'Google Workspace',
    pattern: /_spf\.google\.com|google\.com/i,
    selectors: ['google'],
  },
  {
    platform: 'Proofpoint',
    pattern: /pphosted\.com|ppe-hosted\.com/i,
    selectors: [],
  },
  {
    platform: 'Mimecast',
    pattern: /mimecast/i,
    selectors: [],
  },
  {
    platform: 'Salesforce',
    pattern: /salesforce\.com/i,
    selectors: [],
  },
  {
    platform: 'Mandrill',
    pattern: /mandrillapp\.com/i,
    selectors: [],
  },
  {
    platform: 'Mailgun',
    pattern: /mailgun\.org/i,
    selectors: [],
  },
  {
    platform: 'Amazon SES',
    pattern: /amazonses\.com/i,
    selectors: [],
  },
  {
    platform: 'Zendesk',
    pattern: /zendesk\.com/i,
    selectors: [],
  },
  {
    platform: 'Postmark',
    pattern: /postmarkapp\.com|mtasv\.net/i,
    selectors: [],
  },
];

interface EvaluatedSpfInclude {
  domain: string;
  platform: string;
}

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
    const defaultSelectors = rawSelectors
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => /^[a-z0-9._-]+$/.test(s));

    const { spfDerivedSelectors, evaluatedIncludes } =
      await this.resolveSpfDerivedSelectors(context.domain);
    const allCandidateSelectors = [
      ...new Set([...spfDerivedSelectors, ...defaultSelectors]),
    ];
    const selectorsTruncated =
      allCandidateSelectors.length > MAX_DKIM_SELECTORS;
    const selectors = allCandidateSelectors.slice(0, MAX_DKIM_SELECTORS);

    const selectorOutcomes = await Promise.all(
      selectors.map((selector) =>
        this.lookupSelector(selector, context.domain),
      ),
    );

    const { foundSelectors, dnsRecords, transientErrorCount, lastError } =
      this.summarizeSelectorOutcomes(selectorOutcomes);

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
      const truncationNote = selectorsTruncated
        ? ` Selector list truncated to ${MAX_DKIM_SELECTORS} of ${allCandidateSelectors.length} candidates.`
        : '';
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
          spfDerivedSelectors,
          evaluatedIncludes,
          selectorsTruncated,
          totalCandidateSelectors: allCandidateSelectors.length,
          note: 'DKIM selectors are domain/provider-specific; absence of common selectors does not prove DKIM is missing.',
        },
        source: 'dns-txt-dkim',
        observedAt,
        explanation: `DKIM couldn't be checked: we don't know your selector (tried: ${selectors.join(', ')}).${truncationNote}`,
        recommendationCode: 'VERIFY_DKIM_SELECTOR',
        errorReason:
          'No matching DKIM selector discovered from common selector list',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords,
      };
    }

    const validFound = foundSelectors.filter((f) => f.validKey);
    const hasRevokedOnly = validFound.length === 0;
    const truncationNote = selectorsTruncated
      ? ` (selector list truncated to ${MAX_DKIM_SELECTORS} of ${allCandidateSelectors.length} candidates)`
      : '';

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: hasRevokedOnly ? 'WARNING' : 'PASS',
      severity: hasRevokedOnly ? 'MEDIUM' : 'LOW',
      observedValue: foundSelectors.map((f) => f.selector).join(', '),
      expectedCondition: 'Valid non-empty DKIM public key (p=...)',
      evidence: {
        checkedSelectors: selectors,
        spfDerivedSelectors,
        evaluatedIncludes,
        selectorsTruncated,
        totalCandidateSelectors: allCandidateSelectors.length,
        foundSelectors: foundSelectors.map((f) => ({
          selector: f.selector,
          validKey: f.validKey,
        })),
      },
      source: 'dns-txt-dkim',
      observedAt,
      explanation: hasRevokedOnly
        ? `DKIM selector record(s) found, but the public key appears empty/revoked (p=).${truncationNote}`
        : `Valid DKIM public key record found for selector(s): ${validFound.map((f) => f.selector).join(', ')}.${truncationNote}`,
      recommendationCode: hasRevokedOnly ? 'ROTATE_DKIM_KEY' : null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords,
    };
  }

  private summarizeSelectorOutcomes(
    selectorOutcomes: Array<{
      dnsRecord: ObservedDnsRecord | null;
      found: { selector: string; record: string; validKey: boolean } | null;
      transientError: string | null;
    }>,
  ) {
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

    return { foundSelectors, dnsRecords, transientErrorCount, lastError };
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

  private async resolveSpfDerivedSelectors(domain: string): Promise<{
    spfDerivedSelectors: string[];
    evaluatedIncludes: EvaluatedSpfInclude[];
  }> {
    const derived: string[] = [];
    const evaluatedIncludes: EvaluatedSpfInclude[] = [];
    const visited = new Set<string>();
    const state = { lookups: 0 };

    await this.collectSpfIncludesRecursive(
      domain.toLowerCase(),
      0,
      visited,
      state,
      evaluatedIncludes,
      derived,
      false,
    );

    return {
      spfDerivedSelectors: [...new Set(derived)],
      evaluatedIncludes,
    };
  }

  private async collectSpfIncludesRecursive(
    domain: string,
    depth: number,
    visited: Set<string>,
    state: { lookups: number },
    evaluatedIncludes: EvaluatedSpfInclude[],
    derived: string[],
    recordTarget: boolean,
  ): Promise<void> {
    if (
      depth > MAX_SPF_INCLUDE_DEPTH ||
      state.lookups >= MAX_SPF_INCLUDE_LOOKUPS ||
      visited.has(domain)
    ) {
      return;
    }
    visited.add(domain);

    if (recordTarget) {
      const matched = SPF_SENDER_SELECTOR_MAP.find((m) =>
        m.pattern.test(domain),
      );
      const cleanDomain = domain
        .replace(/(?:%\{[^}]+\}\.?)+/g, '')
        .replace(/^\.+/, '');
      evaluatedIncludes.push({
        domain: cleanDomain || (matched?.platform ?? 'macro-spf-include'),
        platform: matched?.platform ?? 'unknown sender',
      });
      if (matched && matched.selectors.length > 0) {
        derived.push(...matched.selectors);
      }
    }

    if (domain.includes('%{')) {
      return;
    }

    try {
      const txtRows = await this.dnsResolver.resolveTxt(domain);
      const spf = txtRows
        .map((chunks) => chunks.join(''))
        .find((s) => /^v=spf1(\s|$)/i.test(s.trim()));

      if (!spf) {
        return;
      }

      const targets = this.extractSpfTargets(spf, state);
      await Promise.all(
        targets.map((target) =>
          this.collectSpfIncludesRecursive(
            target,
            depth + 1,
            visited,
            state,
            evaluatedIncludes,
            derived,
            true,
          ),
        ),
      );
    } catch {
      // Ignore transient/missing TXT on nested SPF include during DKIM hint discovery
    }
  }

  private extractSpfTargets(spf: string, state: { lookups: number }): string[] {
    const targets: string[] = [];
    for (const token of spf.trim().split(/\s+/).slice(1)) {
      if (state.lookups >= MAX_SPF_INCLUDE_LOOKUPS) {
        break;
      }
      const stripped = token.replace(/^[+\-~?]/, '').toLowerCase();
      let target = '';
      if (stripped.startsWith('include:')) {
        target = stripped.slice('include:'.length);
      } else if (stripped.startsWith('redirect=')) {
        target = stripped.slice('redirect='.length);
      }
      if (target) {
        state.lookups += 1;
        targets.push(target);
      }
    }
    return targets;
  }
}
