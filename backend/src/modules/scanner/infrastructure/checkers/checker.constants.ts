import { DnsLookupError } from '../../../../infrastructure/dns/dns-resolver.interface';

export const DOMAIN_CHECKER_VERSION = '1.0.0';

export function isDnsNotFoundError(error: unknown): boolean {
  return (
    error instanceof DnsLookupError &&
    (error.code === 'NXDOMAIN' || error.code === 'NODATA')
  );
}

export function getDnsErrorMessage(error: unknown): string {
  if (error instanceof DnsLookupError) {
    return `${error.code}: ${error.message}`;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return 'Unknown DNS error';
}
