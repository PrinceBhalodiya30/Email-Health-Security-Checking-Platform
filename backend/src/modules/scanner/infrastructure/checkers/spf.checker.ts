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

const LOOKUP_MECHANISMS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);

const SPF_TOKEN_PATTERNS: RegExp[] = [
  /^all$/,
  /^include:\S+$/,
  /^a(?::[^/\s]+)?(?:\/\d+)?$/,
  /^mx(?::[^/\s]+)?(?:\/\d+)?$/,
  /^ip4:[0-9./]+$/,
  /^ip6:[0-9a-fA-F:/]+$/,
  /^exists:\S+$/,
  /^ptr(?::\S+)?$/,
  /^redirect=\S+$/,
  /^exp=\S+$/,
];

function isValidSpfMechanism(token: string): boolean {
  const stripped = token.replace(/^[+\-~?]/, '');
  return SPF_TOKEN_PATTERNS.some((pattern) => pattern.test(stripped));
}

function parseSpfTokens(tokens: string[]): {
  invalidTokens: string[];
  includes: string[];
  lookupCount: number;
  allQualifier: string | null;
} {
  const invalidTokens: string[] = [];
  const includes: string[] = [];
  let lookupCount = 0;
  let allQualifier: string | null = null;

  for (const token of tokens) {
    if (!isValidSpfMechanism(token)) {
      invalidTokens.push(token);
      continue;
    }
    const stripped = token.replace(/^[+\-~?]/, '');
    const mechName = stripped.split(/[:/=]/)[0].toLowerCase();

    if (LOOKUP_MECHANISMS.has(mechName) || mechName === 'redirect') {
      lookupCount += 1;
    }
    if (mechName === 'include') {
      includes.push(stripped.slice('include:'.length));
    }
    if (mechName === 'all') {
      const prefix = token[0];
      allQualifier = ['-', '~', '?', '+'].includes(prefix) ? prefix : '+';
    }
  }

  return { invalidTokens, includes, lookupCount, allQualifier };
}

@Injectable()
export class SpfChecker implements DomainChecker {
  readonly checkType = 'SPF' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    let resolverSource = 'dns-txt';
    try {
      const txtLookup = this.dnsResolver.resolveTxtWithMeta
        ? await this.dnsResolver.resolveTxtWithMeta(context.domain)
        : {
            records: await this.dnsResolver.resolveTxt(context.domain),
            resolver: 'dns-txt',
          };
      const txtRows = txtLookup.records;
      resolverSource = `dns-txt:${txtLookup.resolver}`;
      const txtStrings = txtRows.map((chunks) => chunks.join(''));
      const spfRecords = txtStrings.filter((s) =>
        /^v=spf1(\s|$)/i.test(s.trim()),
      );

      const dnsRecord = {
        queryName: context.domain,
        recordType: 'TXT',
        rcode: 'NOERROR',
        answers: txtStrings,
        queriedAt: observedAt,
      };

      if (spfRecords.length === 0) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: null,
          expectedCondition:
            'Exactly one valid v=spf1 TXT record ending with -all or ~all',
          evidence: { spfRecords: [] },
          source: resolverSource,
          observedAt,
          explanation: 'No SPF (v=spf1) record was found.',
          recommendationCode: 'ADD_SPF_RECORD',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      if (spfRecords.length > 1) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: spfRecords.join(' | '),
          expectedCondition: 'Only one SPF record per domain (RFC 7208)',
          evidence: { spfRecords },
          source: resolverSource,
          observedAt,
          explanation: `Multiple SPF records (${spfRecords.length}) found. RFC 7208 treats multiple SPF records as PermError.`,
          recommendationCode: 'MERGE_SPF_RECORDS',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      const raw = spfRecords[0].trim();
      const tokens = raw.split(/\s+/).slice(1);
      const { invalidTokens, includes, lookupCount, allQualifier } =
        parseSpfTokens(tokens);

      const detectedSenders = this.detectSenders(includes);

      if (invalidTokens.length > 0) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: raw,
          expectedCondition: 'Syntactically valid SPF mechanisms',
          evidence: {
            spfRecords,
            invalidTokens,
            lookupCount,
            detectedSenders,
          },
          source: resolverSource,
          observedAt,
          explanation: `SPF record contains invalid syntax tokens: ${invalidTokens.join(', ')}.`,
          recommendationCode: 'FIX_SPF_SYNTAX',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      if (allQualifier === '+') {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'CRITICAL',
          observedValue: raw,
          expectedCondition: 'SPF should end with -all or ~all, never +all',
          evidence: { spfRecords, allQualifier, lookupCount, detectedSenders },
          source: resolverSource,
          observedAt,
          explanation:
            'SPF uses +all, allowing any server on the internet to pass SPF for this domain.',
          recommendationCode: 'FIX_SPF_PLUS_ALL',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      if (lookupCount > 10) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'FAIL',
          severity: 'HIGH',
          observedValue: raw,
          expectedCondition:
            'SPF DNS lookup count must not exceed 10 (RFC 7208)',
          evidence: { spfRecords, allQualifier, lookupCount, detectedSenders },
          source: resolverSource,
          observedAt,
          explanation: `Top-level SPF record already requires ${lookupCount} DNS lookups (limit is 10).`,
          recommendationCode: 'REDUCE_SPF_LOOKUPS',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [dnsRecord],
        };
      }

      const missingStrictAll = allQualifier === null || allQualifier === '?';
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: missingStrictAll ? 'WARNING' : 'PASS',
        severity: missingStrictAll ? 'MEDIUM' : 'LOW',
        observedValue: raw,
        expectedCondition:
          'Valid SPF record with <= 10 DNS lookups and -all or ~all',
        evidence: {
          spfRecords,
          includes,
          allQualifier,
          topLevelLookupCount: lookupCount,
          detectedSenders,
          note: 'Nested include lookups are not recursively expanded to avoid unbounded DNS queries.',
        },
        source: resolverSource,
        observedAt,
        explanation: missingStrictAll
          ? 'SPF record is syntactically valid but lacks a strict -all or ~all enforcement qualifier.'
          : 'Valid SPF record found with safe top-level lookup count and enforcement qualifier.',
        recommendationCode: missingStrictAll ? 'STRENGTHEN_SPF_ALL' : null,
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
          expectedCondition: 'Valid v=spf1 TXT record',
          evidence: { spfRecords: [] },
          source: resolverSource,
          observedAt,
          explanation: 'No TXT/SPF record found for this domain.',
          recommendationCode: 'ADD_SPF_RECORD',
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
        expectedCondition: 'Valid SPF record',
        evidence: { error: reason },
        source: resolverSource,
        observedAt,
        explanation:
          'SPF DNS lookup failed due to a resolver error or timeout.',
        recommendationCode: null,
        errorReason: reason,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }
  }

  private detectSenders(includes: string[]): string[] {
    const senders = new Set<string>();
    for (const inc of includes) {
      const lower = inc.toLowerCase();
      if (lower.includes('google.com')) senders.add('google');
      if (lower.includes('outlook.com')) senders.add('microsoft365');
      if (lower.includes('amazonses.com')) senders.add('amazon_ses');
      if (lower.includes('sendgrid.net')) senders.add('sendgrid');
      if (lower.includes('mailgun.org')) senders.add('mailgun');
    }
    return [...senders];
  }
}
