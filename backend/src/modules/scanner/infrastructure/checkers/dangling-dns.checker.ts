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
  isDnsNotFoundError,
} from './checker.constants';

const SUBDOMAINS_TO_CHECK = ['www', 'mail', 'autodiscover'];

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
        this.findDanglingCnamesForSubdomain(fqdn),
      ),
    );
    const suspectedDangling = perSubdomainResults.flat();

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus: suspectedDangling.length > 0 ? 'WARNING' : 'PASS',
      severity: suspectedDangling.length > 0 ? 'HIGH' : 'LOW',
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
      explanation:
        suspectedDangling.length > 0
          ? `Found ${suspectedDangling.length} subdomain CNAME(s) pointing to an NXDOMAIN target (suspected dangling DNS risk).`
          : `Checked ${checkedSubdomains.length} standard subdomains; no dangling CNAME targets detected.`,
      recommendationCode:
        suspectedDangling.length > 0 ? 'REMOVE_DANGLING_CNAME' : null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords: [],
    };
  }

  private async findDanglingCnamesForSubdomain(fqdn: string): Promise<
    Array<{
      subdomain: string;
      cnameTarget: string;
      classification: string;
      serviceHint: string | null;
      takeoverConfirmed: boolean;
      reason: string;
    }>
  > {
    let cnames: string[];
    try {
      cnames = await this.dnsResolver.resolveCname(fqdn);
    } catch {
      return [];
    }

    const checks = await Promise.all(
      cnames.slice(0, 2).map(async (target) => {
        const isNxDomain = await this.isTargetNxDomain(target);
        if (!isNxDomain) {
          return null;
        }
        const serviceHint = matchThirdPartyService(target);
        return {
          subdomain: fqdn,
          cnameTarget: target,
          classification: serviceHint
            ? 'THIRD_PARTY_UNCLAIMED_CANDIDATE'
            : 'NXDOMAIN_TARGET',
          serviceHint,
          takeoverConfirmed: false,
          reason: serviceHint
            ? `CNAME points to ${serviceHint} target returning NXDOMAIN (suspected unclaimed service; takeover not confirmed)`
            : 'CNAME target resolved to NXDOMAIN (suspected dangling DNS risk; takeover not confirmed)',
        };
      }),
    );

    return checks.filter(
      (item): item is NonNullable<typeof item> => item !== null,
    );
  }

  private async isTargetNxDomain(target: string): Promise<boolean> {
    try {
      await this.dnsResolver.resolveA(target);
      return false;
    } catch (err) {
      return (
        err instanceof DnsLookupError &&
        err.code === 'NXDOMAIN' &&
        isDnsNotFoundError(err)
      );
    }
  }
}
