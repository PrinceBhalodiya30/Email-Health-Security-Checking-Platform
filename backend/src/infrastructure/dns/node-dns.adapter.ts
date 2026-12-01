import * as dns from 'node:dns/promises';
import { Injectable, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { SafeHttpClientService } from '../security/safe-http-client.service';
import {
  CaaRecordResult,
  DnsErrorCode,
  DnsLookupError,
  DnsResolver,
  MxRecordResult,
  TxtLookupWithMeta,
} from './dns-resolver.interface';

const DEFAULT_DNS_TIMEOUT_MS = 5_000;
const DEFAULT_FALLBACK_SERVERS = ['1.1.1.1', '8.8.8.8'];
const DEFAULT_DOH_FALLBACK_URL = 'https://cloudflare-dns.com/dns-query';

interface DohTxtResponse {
  Status?: number;
  Answer?: Array<{ type?: number; data?: string }>;
}

@Injectable()
export class NodeDnsAdapter implements DnsResolver {
  private readonly defaultTimeoutMs: number;
  private readonly fallbackServers: string[];
  private readonly dohFallbackUrl: string;

  constructor(
    @Optional() configService?: ConfigService,
    @Optional() private readonly httpClient?: SafeHttpClientService,
  ) {
    this.defaultTimeoutMs =
      configService?.get<number>('DNS_TIMEOUT_MS', DEFAULT_DNS_TIMEOUT_MS) ??
      DEFAULT_DNS_TIMEOUT_MS;
    const rawFallback = configService?.get<string>(
      'DNS_FALLBACK_SERVERS',
      DEFAULT_FALLBACK_SERVERS.join(','),
    );
    this.fallbackServers = (rawFallback ?? DEFAULT_FALLBACK_SERVERS.join(','))
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    this.dohFallbackUrl =
      configService
        ?.get<string>('DNS_DOH_FALLBACK_URL', DEFAULT_DOH_FALLBACK_URL)
        ?.trim() ?? DEFAULT_DOH_FALLBACK_URL;
  }

  async resolveTxt(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<string[][]> {
    const result = await this.resolveTxtWithMeta(hostname, timeoutMs);
    return result.records;
  }

  async resolveTxtWithMeta(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<TxtLookupWithMeta> {
    const perAttemptTimeout = Math.min(timeoutMs, 2_500);
    const candidates: Array<{ label: string; server?: string }> = [
      { label: 'system-dns' },
      ...this.fallbackServers.map((server) => ({ label: server, server })),
    ];

    try {
      return await this.tryTxtCandidates(
        hostname,
        candidates,
        0,
        perAttemptTimeout,
      );
    } catch (error) {
      if (this.isAuthoritativeNegative(error)) {
        throw error;
      }
      if (this.httpClient && this.dohFallbackUrl) {
        return this.resolveTxtViaDoh(
          hostname,
          this.dohFallbackUrl,
          Math.min(timeoutMs, 3_000),
        );
      }
      throw error;
    }
  }

  private async tryTxtCandidates(
    hostname: string,
    candidates: Array<{ label: string; server?: string }>,
    index: number,
    timeoutMs: number,
  ): Promise<TxtLookupWithMeta> {
    const candidate = candidates[index];
    try {
      const resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
      if (candidate.server) {
        resolver.setServers([candidate.server]);
      }
      const records = await this.execute(
        resolver.resolveTxt(hostname),
        timeoutMs,
      );
      return { records, resolver: candidate.label };
    } catch (error) {
      if (
        this.isAuthoritativeNegative(error) ||
        index + 1 >= candidates.length
      ) {
        throw error;
      }
      return this.tryTxtCandidates(hostname, candidates, index + 1, timeoutMs);
    }
  }

  private isAuthoritativeNegative(error: unknown): boolean {
    return (
      error instanceof DnsLookupError &&
      (error.code === 'NXDOMAIN' || error.code === 'NODATA')
    );
  }

  private async resolveTxtViaDoh(
    hostname: string,
    dohUrl: string,
    timeoutMs: number,
  ): Promise<TxtLookupWithMeta> {
    const url = `${dohUrl}?name=${encodeURIComponent(hostname)}&type=TXT`;
    const response = await this.httpClient!.get(url, {
      allowHttp: false,
      maxRedirects: 2,
      timeoutMs,
      maxResponseBytes: 131_072,
      headers: {
        Accept: 'application/dns-json',
        'User-Agent': 'EmailHealthSecurityPlatform/1.0',
      },
    });

    if (response.statusCode !== 200) {
      throw new DnsLookupError(
        'SERVFAIL',
        `DoH fallback returned HTTP ${response.statusCode}`,
      );
    }

    const parsed = JSON.parse(response.body) as DohTxtResponse;
    if (parsed.Status === 3) {
      throw new DnsLookupError('NXDOMAIN', `queryTxt ENOTFOUND ${hostname}`);
    }
    if (parsed.Status === 2) {
      throw new DnsLookupError('SERVFAIL', `queryTxt ESERVFAIL ${hostname}`);
    }

    const txtAnswers = (parsed.Answer ?? []).filter(
      (a) => a.type === 16 && typeof a.data === 'string',
    );
    if (txtAnswers.length === 0) {
      throw new DnsLookupError('NODATA', `queryTxt ENODATA ${hostname}`);
    }

    const records = txtAnswers.map((a) => this.parseDohTxtData(a.data!));
    return { records, resolver: dohUrl };
  }

  private parseDohTxtData(raw: string): string[] {
    const segments: string[] = [];
    const regex = /"((?:[^"\\]|\\.)*)"/g;
    let match = regex.exec(raw);
    while (match !== null) {
      segments.push(match[1].replace(/\\"/g, '"').replace(/\\\\/g, '\\'));
      match = regex.exec(raw);
    }
    if (segments.length > 0) {
      return segments;
    }
    return [raw.replace(/^"|"$/g, '')];
  }

  async resolveMx(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<MxRecordResult[]> {
    return this.execute(dns.resolveMx(hostname), timeoutMs);
  }

  async resolveA(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<string[]> {
    return this.execute(dns.resolve4(hostname), timeoutMs);
  }

  async resolveAaaa(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<string[]> {
    return this.execute(dns.resolve6(hostname), timeoutMs);
  }

  async resolveCaa(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<CaaRecordResult[]> {
    return this.execute(dns.resolveCaa(hostname), timeoutMs);
  }

  async resolveNs(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<string[]> {
    return this.execute(dns.resolveNs(hostname), timeoutMs);
  }

  async resolveCname(
    hostname: string,
    timeoutMs = this.defaultTimeoutMs,
  ): Promise<string[]> {
    return this.execute(dns.resolveCname(hostname), timeoutMs);
  }

  private async execute<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<T>((_, reject) => {
          timer = setTimeout(() => {
            reject(
              new DnsLookupError(
                'TIMEOUT',
                `DNS lookup timed out after ${timeoutMs}ms`,
              ),
            );
          }, timeoutMs);
        }),
      ]);
    } catch (error) {
      if (error instanceof DnsLookupError) {
        throw error;
      }
      throw this.classifyDnsError(error);
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
    }
  }

  private classifyDnsError(error: unknown): DnsLookupError {
    const code =
      typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      typeof (error as { code?: unknown }).code === 'string'
        ? (error as { code: string }).code
        : '';
    const message =
      error instanceof Error ? error.message : 'Unknown DNS lookup error';

    let mapped: DnsErrorCode = 'UNKNOWN';
    if (code === 'ENOTFOUND' || code === 'NXDOMAIN') {
      mapped = 'NXDOMAIN';
    } else if (code === 'ENODATA') {
      mapped = 'NODATA';
    } else if (code === 'ESERVFAIL' || code === 'EREFUSED') {
      mapped = 'SERVFAIL';
    } else if (code === 'ETIMEOUT') {
      mapped = 'TIMEOUT';
    } else if (code === 'EBADRESP' || code === 'EBADQUERY') {
      mapped = 'MALFORMED';
    }

    return new DnsLookupError(mapped, message);
  }
}
