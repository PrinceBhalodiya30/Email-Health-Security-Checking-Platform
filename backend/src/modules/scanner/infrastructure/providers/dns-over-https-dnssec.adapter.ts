import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { SafeHttpClientService } from '../../../../infrastructure/security/safe-http-client.service';
import {
  DnssecLookupResult,
  DnssecProvider,
} from '../../domain/dnssec-provider.interface';

interface DohJsonResponse {
  Status?: number;
  AD?: boolean;
}

@Injectable()
export class DnsOverHttpsDnssecAdapter implements DnssecProvider {
  constructor(
    private readonly configService: ConfigService,
    private readonly httpClient: SafeHttpClientService,
  ) {}

  async checkDnssec(domain: string): Promise<DnssecLookupResult> {
    const dohUrl = this.configService.get<string>('DOH_DNSSEC_URL', '').trim();

    if (!dohUrl) {
      return {
        status: 'UNCONFIGURED',
        adFlag: null,
        source: 'none',
        observedAt: new Date(),
        reason:
          'Trustworthy validating DoH resolver (DOH_DNSSEC_URL) is not configured',
      };
    }

    const url = `${dohUrl}?name=${encodeURIComponent(domain)}&type=SOA&do=1&cd=0`;
    try {
      const response = await this.httpClient.get(url, {
        allowHttp: false,
        maxRedirects: 2,
        timeoutMs: 5_000,
        maxResponseBytes: 65_536,
        headers: {
          Accept: 'application/dns-json',
          'User-Agent': 'EmailHealthSecurityPlatform/1.0',
        },
      });

      if (response.statusCode !== 200) {
        return {
          status: 'INDETERMINATE',
          adFlag: null,
          source: dohUrl,
          observedAt: new Date(),
          reason: `DoH resolver returned HTTP ${response.statusCode}`,
        };
      }

      const parsed = JSON.parse(response.body) as DohJsonResponse;
      if (typeof parsed.AD !== 'boolean') {
        return {
          status: 'INDETERMINATE',
          adFlag: null,
          source: dohUrl,
          observedAt: new Date(),
          reason: 'DoH resolver did not expose DNSSEC AD validation flag',
        };
      }

      if (parsed.Status === 2) {
        return {
          status: 'BOGUS',
          adFlag: false,
          source: dohUrl,
          observedAt: new Date(),
          reason: 'DNSSEC validation failed (SERVFAIL with AD=false)',
        };
      }

      return {
        status: parsed.AD ? 'SECURE' : 'INSECURE',
        adFlag: parsed.AD,
        source: dohUrl,
        observedAt: new Date(),
        reason: null,
      };
    } catch (error) {
      return {
        status: 'ERROR',
        adFlag: null,
        source: dohUrl,
        observedAt: new Date(),
        reason:
          error instanceof Error ? error.message : 'DoH DNSSEC lookup failed',
      };
    }
  }
}
