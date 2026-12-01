import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../infrastructure/dns/dns-resolver.interface';

export type DisposableDetectionStatus =
  'CHECKED' | 'LIST_UNAVAILABLE_FALLBACK' | 'MX_UNAVAILABLE_FALLBACK';

export interface DisposableCheckResult {
  isDisposable: boolean;
  reasonCode: string;
  detectionStatus: DisposableDetectionStatus;
  listVersion: string;
}

const KNOWN_DISPOSABLE_MX_SUFFIXES = [
  '.mailinator.com',
  'mailinator.com',
  '.guerrillamail.com',
  'guerrillamail.com',
  '.10minutemail.com',
  '10minutemail.com',
  '.yopmail.com',
  'yopmail.com',
  '.trashmail.com',
  'trashmail.com',
  '.temp-mail.org',
  'temp-mail.org',
  '.throwawaymail.com',
  'throwawaymail.com',
  '.getnada.com',
  'getnada.com',
];

const MAINSTREAM_PROVIDER_ALLOWLIST = new Set([
  'gmail.com',
  'googlemail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'msn.com',
  'yahoo.com',
  'icloud.com',
  'me.com',
  'proton.me',
  'protonmail.com',
  'zoho.com',
  'fastmail.com',
]);

@Injectable()
export class DisposableEmailService {
  private readonly logger = new Logger(DisposableEmailService.name);
  private readonly disposableSet: Set<string> | null;
  private readonly listVersion = 'disposable-email-domains-npm';

  constructor(
    private readonly configService: ConfigService,
    @Optional()
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver?: DnsResolver,
    @Optional()
    customDomainsOverride?: string[] | null,
  ) {
    if (customDomainsOverride === null) {
      this.disposableSet = null;
    } else if (Array.isArray(customDomainsOverride)) {
      this.disposableSet = new Set(
        customDomainsOverride.map((d) => d.trim().toLowerCase()),
      );
    } else {
      this.disposableSet = this.loadBundledDisposableDomains();
    }
  }

  async checkDomain(domain: string): Promise<DisposableCheckResult> {
    const normalized = domain.trim().toLowerCase();

    if (MAINSTREAM_PROVIDER_ALLOWLIST.has(normalized)) {
      return {
        isDisposable: false,
        reasonCode: 'MAINSTREAM_PROVIDER_ALLOWED',
        detectionStatus: 'CHECKED',
        listVersion: this.listVersion,
      };
    }

    const fallbackPolicy = this.configService.get<string>(
      'DISPOSABLE_EMAIL_FALLBACK_POLICY',
      'ALLOW_WITH_RATE_LIMIT',
    );

    if (!this.disposableSet) {
      const shouldBlock = fallbackPolicy.toUpperCase() === 'BLOCK';
      this.logger.warn(
        `Disposable domain list unavailable; applying fallback policy=${fallbackPolicy} domain=${normalized}`,
      );
      return {
        isDisposable: shouldBlock,
        reasonCode: shouldBlock
          ? 'DISPOSABLE_LIST_UNAVAILABLE_BLOCKED'
          : 'DISPOSABLE_LIST_UNAVAILABLE_ALLOWED',
        detectionStatus: 'LIST_UNAVAILABLE_FALLBACK',
        listVersion: 'unavailable',
      };
    }

    if (this.matchesDomainOrParent(normalized, this.disposableSet)) {
      return {
        isDisposable: true,
        reasonCode: 'DISPOSABLE_DOMAIN_LIST_MATCH',
        detectionStatus: 'CHECKED',
        listVersion: this.listVersion,
      };
    }

    // Layer 2: MX host fingerprinting to catch brand-new temp domains sharing known disposable MX servers
    if (this.dnsResolver) {
      try {
        const mxRecords = await this.dnsResolver.resolveMx(normalized, 2_000);
        const matchedDisposableMx = mxRecords.some((mx) => {
          const exchange = mx.exchange.trim().toLowerCase().replace(/\.$/, '');
          return KNOWN_DISPOSABLE_MX_SUFFIXES.some(
            (suffix) => exchange === suffix || exchange.endsWith(suffix),
          );
        });
        if (matchedDisposableMx) {
          return {
            isDisposable: true,
            reasonCode: 'DISPOSABLE_MX_FINGERPRINT_MATCH',
            detectionStatus: 'CHECKED',
            listVersion: this.listVersion,
          };
        }
      } catch {
        // Do not reject legitimate or unknown domains solely on transient MX failure
        return {
          isDisposable: false,
          reasonCode: 'MX_CHECK_SKIPPED_ON_ERROR',
          detectionStatus: 'MX_UNAVAILABLE_FALLBACK',
          listVersion: this.listVersion,
        };
      }
    }

    return {
      isDisposable: false,
      reasonCode: 'CLEAN',
      detectionStatus: 'CHECKED',
      listVersion: this.listVersion,
    };
  }

  private matchesDomainOrParent(domain: string, set: Set<string>): boolean {
    const parts = domain.split('.');
    for (let i = 0; i <= parts.length - 2; i++) {
      const candidate = parts.slice(i).join('.');
      if (set.has(candidate)) {
        return true;
      }
    }
    return false;
  }

  private loadBundledDisposableDomains(): Set<string> | null {
    try {
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const list = require('disposable-email-domains') as unknown;
      if (!Array.isArray(list)) {
        return null;
      }
      return new Set(
        list
          .filter((item): item is string => typeof item === 'string')
          .map((item) => item.trim().toLowerCase()),
      );
    } catch (error) {
      this.logger.error(
        `Failed to load disposable-email-domains package: ${error instanceof Error ? error.message : 'unknown error'}`,
      );
      return null;
    }
  }
}
