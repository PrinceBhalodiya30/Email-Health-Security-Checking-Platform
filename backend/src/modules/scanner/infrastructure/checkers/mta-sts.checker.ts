import { Inject, Injectable } from '@nestjs/common';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { SafeHttpClientService } from '../../../../infrastructure/security/safe-http-client.service';
import { DomainChecker } from '../../domain/checker.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import {
  DOMAIN_CHECKER_VERSION,
  getDnsErrorMessage,
  isDnsNotFoundError,
} from './checker.constants';

@Injectable()
export class MtaStsChecker implements DomainChecker {
  readonly checkType = 'MTA_STS' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
    private readonly httpClient: SafeHttpClientService,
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
          expectedCondition: 'Valid _mta-sts TXT record and HTTPS policy file',
          evidence: { error: reason },
          source: 'dns-txt-mta-sts',
          observedAt,
          explanation:
            'MTA-STS check failed because MX DNS lookup failed due to a resolver error or timeout.',
          recommendationCode: null,
          errorReason: reason,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [],
        },
      };
    }
  }

  private async resolveMtaStsTxt(
    txtName: string,
    observedAt: Date,
  ): Promise<{ dnsTxt: string | null; errorResult?: CheckerResult }> {
    try {
      const rows = await this.dnsResolver.resolveTxt(txtName);
      const strings = rows.map((c) => c.join(''));
      return {
        dnsTxt: strings.find((s) => /^v=STSv1/i.test(s.trim())) ?? null,
      };
    } catch (error) {
      if (isDnsNotFoundError(error)) {
        return { dnsTxt: null };
      }
      const reason = getDnsErrorMessage(error);
      return {
        dnsTxt: null,
        errorResult: {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'ERROR',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'Valid _mta-sts TXT record and HTTPS policy file',
          evidence: { error: reason },
          source: 'dns-txt-mta-sts',
          observedAt,
          explanation: 'MTA-STS DNS lookup failed due to a resolver error.',
          recommendationCode: null,
          errorReason: reason,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [],
        },
      };
    }
  }

  private buildPolicyResponseResult(
    txtName: string,
    dnsTxt: string,
    policyUrl: string,
    statusCode: number,
    observedAt: Date,
  ): CheckerResult {
    const isConfirmedMissing = statusCode === 404 || statusCode === 410;
    return {
      checkType: this.checkType,
      category: 'DELIVERY',
      logicalStatus: isConfirmedMissing ? 'FAIL' : 'ERROR',
      severity: isConfirmedMissing ? 'MEDIUM' : 'LOW',
      observedValue: dnsTxt,
      expectedCondition: 'HTTPS MTA-STS policy file returning HTTP 200',
      evidence: {
        dnsTxt,
        policyUrl,
        policyStatusCode: statusCode,
        policyFetched: false,
      },
      source: 'mta-sts-https',
      observedAt,
      explanation: isConfirmedMissing
        ? `MTA-STS DNS record exists, but fetching ${policyUrl} returned HTTP ${statusCode} (policy not found).`
        : `MTA-STS DNS record exists, but fetching ${policyUrl} returned HTTP ${statusCode}; policy validity could not be confirmed.`,
      recommendationCode: isConfirmedMissing ? 'FIX_MTA_STS_POLICY_HOST' : null,
      errorReason: `HTTP ${statusCode}`,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [
        {
          queryName: txtName,
          recordType: 'TXT',
          rcode: 'NOERROR',
          answers: [dnsTxt],
          queriedAt: observedAt,
        },
      ],
    };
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
        expectedCondition: 'Valid _mta-sts TXT record and HTTPS policy file',
        evidence: {
          limitation:
            'No MX records exist for this domain; MTA-STS check not applicable.',
        },
        source: 'dns-txt-mta-sts',
        observedAt,
        explanation:
          'No MX records exist for this domain; MTA-STS check skipped.',
        recommendationCode: null,
        errorReason: 'No MX records exist for this domain',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const txtName = `_mta-sts.${context.domain}`;
    const policyUrl = `https://mta-sts.${context.domain}/.well-known/mta-sts.txt`;
    const txtResult = await this.resolveMtaStsTxt(txtName, observedAt);
    if (txtResult.errorResult) {
      return txtResult.errorResult;
    }

    const dnsTxt = txtResult.dnsTxt;
    if (!dnsTxt) {
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: 'WARNING',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          '_mta-sts TXT record and /.well-known/mta-sts.txt policy',
        evidence: { dnsTxt: null, policyFetched: false },
        source: 'dns-txt-mta-sts',
        observedAt,
        explanation: 'No MTA-STS DNS TXT record (v=STSv1) was found.',
        recommendationCode: 'ADD_MTA_STS',
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    return this.fetchAndEvaluatePolicy(txtName, dnsTxt, policyUrl, observedAt);
  }

  private async fetchAndEvaluatePolicy(
    txtName: string,
    dnsTxt: string,
    policyUrl: string,
    observedAt: Date,
  ): Promise<CheckerResult> {
    try {
      const response = await this.httpClient.get(policyUrl, {
        allowHttp: false,
        maxRedirects: 2,
        timeoutMs: 5_000,
        maxResponseBytes: 65_536,
      });

      if (response.statusCode !== 200) {
        return this.buildPolicyResponseResult(
          txtName,
          dnsTxt,
          policyUrl,
          response.statusCode,
          observedAt,
        );
      }

      const policy = this.parsePolicy(response.body);
      const valid =
        policy.version === 'STSv1' &&
        (policy.mode === 'enforce' || policy.mode === 'testing') &&
        policy.mx.length > 0 &&
        policy.mx.every((pattern) => this.isValidMxPattern(pattern)) &&
        policy.maxAge !== null;

      if (!valid) {
        return {
          checkType: this.checkType,
          category: 'DELIVERY',
          logicalStatus: 'FAIL',
          severity: 'MEDIUM',
          observedValue: dnsTxt,
          expectedCondition: 'Valid STSv1 policy with mode, mx, and max_age',
          evidence: { dnsTxt, policyUrl, policy, policyFetched: true },
          source: 'mta-sts-https',
          observedAt,
          explanation:
            'MTA-STS policy file was retrieved but is missing required fields (version, mode, mx, max_age).',
          recommendationCode: 'FIX_MTA_STS_POLICY_SYNTAX',
          errorReason: null,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords: [
            {
              queryName: txtName,
              recordType: 'TXT',
              rcode: 'NOERROR',
              answers: [dnsTxt],
              queriedAt: observedAt,
            },
          ],
        };
      }

      const isTesting = policy.mode === 'testing';
      return {
        checkType: this.checkType,
        category: 'DELIVERY',
        logicalStatus: isTesting ? 'WARNING' : 'PASS',
        severity: 'LOW',
        observedValue: `${dnsTxt} (mode=${policy.mode})`,
        expectedCondition: 'Valid MTA-STS policy in enforce mode',
        evidence: { dnsTxt, policyUrl, policy, policyFetched: true },
        source: 'mta-sts-https',
        observedAt,
        explanation: isTesting
          ? 'MTA-STS policy is valid and reachable, currently in testing mode.'
          : 'MTA-STS DNS record and HTTPS policy file are valid and enforcing.',
        recommendationCode: isTesting ? 'ENFORCE_MTA_STS' : null,
        errorReason: null,
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [
          {
            queryName: txtName,
            recordType: 'TXT',
            rcode: 'NOERROR',
            answers: [dnsTxt],
            queriedAt: observedAt,
          },
        ],
      };
    } catch (error) {
      return this.buildPolicyRetrievalErrorResult(
        error,
        txtName,
        dnsTxt,
        policyUrl,
        observedAt,
      );
    }
  }

  private buildPolicyRetrievalErrorResult(
    error: unknown,
    txtName: string,
    dnsTxt: string,
    policyUrl: string,
    observedAt: Date,
  ): CheckerResult {
    const reason =
      error instanceof Error ? error.message : 'Policy retrieval failed';
    const isConfirmedNxdomain =
      isDnsNotFoundError(error) ||
      /\b(ENOTFOUND|NXDOMAIN)\b/i.test(reason) ||
      reason.toLowerCase().includes('did not resolve');
    return {
      checkType: this.checkType,
      category: 'DELIVERY',
      logicalStatus: isConfirmedNxdomain ? 'FAIL' : 'ERROR',
      severity: isConfirmedNxdomain ? 'MEDIUM' : 'LOW',
      observedValue: dnsTxt,
      expectedCondition: 'Reachable HTTPS MTA-STS policy file',
      evidence: { dnsTxt, policyUrl, policyFetched: false, error: reason },
      source: 'mta-sts-https',
      observedAt,
      explanation: isConfirmedNxdomain
        ? `MTA-STS DNS record exists, but policy host did not resolve: ${reason}`
        : `MTA-STS DNS record exists, but policy file retrieval failed due to a transient or network error: ${reason}`,
      recommendationCode: isConfirmedNxdomain
        ? 'FIX_MTA_STS_POLICY_HOST'
        : null,
      errorReason: reason,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [
        {
          queryName: txtName,
          recordType: 'TXT',
          rcode: 'NOERROR',
          answers: [dnsTxt],
          queriedAt: observedAt,
        },
      ],
    };
  }

  private isValidMxPattern(pattern: string): boolean {
    return /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(pattern);
  }

  private parsePolicy(body: string): {
    version: string | null;
    mode: string | null;
    mx: string[];
    maxAge: number | null;
  } {
    const policy: {
      version: string | null;
      mode: string | null;
      mx: string[];
      maxAge: number | null;
    } = {
      version: null,
      mode: null,
      mx: [],
      maxAge: null,
    };

    for (const rawLine of body.split(/\r?\n/)) {
      const parsedLine = this.parsePolicyLine(rawLine);
      if (parsedLine) {
        this.applyPolicyField(policy, parsedLine.key, parsedLine.val);
      }
    }

    return policy;
  }

  private parsePolicyLine(
    rawLine: string,
  ): { key: string; val: string } | null {
    const line = rawLine.trim();
    const idx = line.indexOf(':');
    if (idx <= 0) return null;
    return {
      key: line.slice(0, idx).trim().toLowerCase(),
      val: line.slice(idx + 1).trim(),
    };
  }

  private applyPolicyField(
    policy: {
      version: string | null;
      mode: string | null;
      mx: string[];
      maxAge: number | null;
    },
    key: string,
    val: string,
  ): void {
    switch (key) {
      case 'version':
        policy.version = val;
        break;
      case 'mode':
        policy.mode = val.toLowerCase();
        break;
      case 'mx':
        policy.mx.push(val);
        break;
      case 'max_age': {
        const parsed = Number(val);
        if (Number.isInteger(parsed) && parsed >= 0) {
          policy.maxAge = parsed;
        }
        break;
      }
      default:
        break;
    }
  }
}
