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
        return {
          subdomain: fqdn,
          cnameTarget: target,
          reason:
            'CNAME target resolved to NXDOMAIN (suspected dangling DNS risk)',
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
