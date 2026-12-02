import { Inject, Injectable } from '@nestjs/common';
import {
  DNS_RESOLVER,
  DnsLookupError,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { DomainChecker } from '../../domain/checker.interface';
import { CheckerContext, CheckerResult } from '../../domain/scanner.types';
import {
  DOMAIN_CHECKER_VERSION,
  getDnsErrorMessage,
  isDnsNotFoundError,
} from './checker.constants';

const SUBDOMAINS_TO_CHECK = [
  'www',
  'mail',
  'autodiscover',
  'autoconfig',
  'email',
  'newsletter',
  'shop',
  'store',
  'blog',
  'support',
  'help',
  'portal',
  'app',
  'cdn',
  'status',
];

const THIRD_PARTY_SERVICE_PATTERNS: Array<{
  suffix: string;
  service: string;
}> = [
  { suffix: '.github.io', service: 'GitHub Pages' },
  { suffix: '.herokuapp.com', service: 'Heroku' },
  { suffix: '.azurewebsites.net', service: 'Azure App Service' },
  { suffix: '.cloudapp.net', service: 'Azure CloudApp' },
  { suffix: '.s3.amazonaws.com', service: 'AWS S3' },
  { suffix: '.pantheonsite.io', service: 'Pantheon' },
  { suffix: '.myshopify.com', service: 'Shopify' },
  { suffix: '.fastly.net', service: 'Fastly' },
  { suffix: '.zendesk.com', service: 'Zendesk' },
];

function matchThirdPartyService(target: string): string | null {
  const lower = target.toLowerCase().replace(/\.$/, '');
  const hit = THIRD_PARTY_SERVICE_PATTERNS.find((p) =>
    lower.endsWith(p.suffix),
  );
  return hit ? hit.service : null;
}

function isSameDomainTarget(target: string, rootDomain: string): boolean {
  const normalizedTarget = target.trim().toLowerCase().replace(/\.$/, '');
  const normalizedRoot = rootDomain.trim().toLowerCase().replace(/\.$/, '');
  return (
    normalizedTarget === normalizedRoot ||
    normalizedTarget.endsWith(`.${normalizedRoot}`)
  );
}

@Injectable()
export class DanglingDnsChecker implements DomainChecker {
  readonly checkType = 'FORGOTTEN_SERVICES' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    const checkedSubdomains = SUBDOMAINS_TO_CHECK.map(
      (sub) => `${sub}.${context.domain}`,
    );
    const perSubdomainResults = await Promise.all(
      checkedSubdomains.map((fqdn) =>
        this.findDanglingCnamesForSubdomain(fqdn, context.domain),
      ),
    );
    const suspectedDangling = perSubdomainResults.flatMap((r) => r.findings);
    const transientErrors = perSubdomainResults
      .map((r) => r.error)
      .filter((e): e is string => e !== null);

    if (suspectedDangling.length === 0 && transientErrors.length > 0) {
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'ERROR',
        severity: 'LOW',
        observedValue: null,
        expectedCondition: 'No CNAME records pointing to NXDOMAIN targets',
        evidence: { checkedSubdomains, error: transientErrors[0] },
        source: 'dns-cname-dangling',
        observedAt,
        explanation:
          'Forgotten services check failed due to a DNS resolver error or timeout.',
        recommendationCode: null,
        errorReason: transientErrors[0],
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords: [],
      };
    }

    const hasThirdPartyTakeoverRisk = suspectedDangling.some(
      (s) => s.classification !== 'BROKEN_RECORD',
    );
    const severity =
      suspectedDangling.length > 0 && hasThirdPartyTakeoverRisk
        ? 'HIGH'
        : 'LOW';

    let explanation = `Checked ${checkedSubdomains.length} standard subdomains; no dangling CNAME targets detected.`;
    if (suspectedDangling.length > 0) {
      explanation = hasThirdPartyTakeoverRisk
        ? `Found ${suspectedDangling.length} subdomain CNAME(s) pointing to an external NXDOMAIN target (takeover risk).`
        : `Found ${suspectedDangling.length} subdomain CNAME(s) pointing to a nonexistent hostname inside your own domain (broken record).`;
    }

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: suspectedDangling.length > 0 ? 'WARNING' : 'PASS',
      severity,
      observedValue:
        suspectedDangling.length > 0
          ? suspectedDangling
              .map((s) => `${s.subdomain} -> ${s.cnameTarget}`)
              .join(', ')
          : 'No dangling CNAMEs detected in standard mail/web subdomains',
      expectedCondition: 'No CNAME records pointing to NXDOMAIN targets',
      evidence: {
        checkedSubdomains,
        suspectedDangling,
        note: 'Indicates suspected dangling DNS configuration only; no resource claim or takeover attempt is performed.',
      },
      source: 'dns-cname-dangling',
      observedAt,
      explanation,
      recommendationCode:
        suspectedDangling.length > 0 ? 'REMOVE_DANGLING_CNAME' : null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [],
    };
  }

  private async findDanglingCnamesForSubdomain(
    fqdn: string,
    rootDomain: string,
  ): Promise<{
    findings: Array<{
      subdomain: string;
      cnameTarget: string;
      classification: string;
      serviceHint: string | null;
      takeoverConfirmed: boolean;
      reason: string;
    }>;
    error: string | null;
  }> {
    let cnames: string[];
    try {
      cnames = await this.dnsResolver.resolveCname(fqdn);
    } catch (error) {
      return {
        findings: [],
        error: isDnsNotFoundError(error) ? null : getDnsErrorMessage(error),
      };
    }

    const checks = await Promise.all(
      cnames.slice(0, 2).map(async (target) => {
        const nxResult = await this.isTargetNxDomain(target);
        if (nxResult.error) {
          return { finding: null, error: nxResult.error };
        }
        if (!nxResult.nxdomain) {
          return { finding: null, error: null };
        }
        const sameDomain = isSameDomainTarget(target, rootDomain);
        if (sameDomain) {
          return {
            finding: {
              subdomain: fqdn,
              cnameTarget: target,
              classification: 'BROKEN_RECORD',
              serviceHint: null,
              takeoverConfirmed: false,
              reason:
                'CNAME target is inside the same domain and returns NXDOMAIN (broken record; no external takeover risk)',
            },
            error: null,
          };
        }
        const serviceHint = matchThirdPartyService(target);
        return {
          finding: {
            subdomain: fqdn,
            cnameTarget: target,
            classification: serviceHint
              ? 'THIRD_PARTY_UNCLAIMED_CANDIDATE'
              : 'THIRD_PARTY_TAKEOVER_RISK',
            serviceHint,
            takeoverConfirmed: false,
            reason: serviceHint
              ? `CNAME points to ${serviceHint} target returning NXDOMAIN (takeover risk; takeover not confirmed)`
              : 'CNAME target points to an external host returning NXDOMAIN (takeover risk; takeover not confirmed)',
          },
          error: null,
        };
      }),
    );

    return {
      findings: checks
        .map((c) => c.finding)
        .filter((item): item is NonNullable<typeof item> => item !== null),
      error: checks.find((c) => c.error !== null)?.error ?? null,
    };
  }

  private async isTargetNxDomain(
    target: string,
  ): Promise<{ nxdomain: boolean; error: string | null }> {
    try {
      await this.dnsResolver.resolveA(target);
      return { nxdomain: false, error: null };
    } catch (err) {
      if (
        err instanceof DnsLookupError &&
        err.code === 'NXDOMAIN' &&
        isDnsNotFoundError(err)
      ) {
        return { nxdomain: true, error: null };
      }
      if (isDnsNotFoundError(err)) {
        return { nxdomain: false, error: null };
      }
      return { nxdomain: false, error: getDnsErrorMessage(err) };
    }
  }
}
