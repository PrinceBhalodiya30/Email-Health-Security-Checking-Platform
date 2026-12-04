export const BLOCKLIST_PROVIDER = Symbol('BLOCKLIST_PROVIDER');

export type BlocklistProviderStatus =
  | 'ABUSE_LISTED'
  | 'POLICY_LISTED'
  | 'NOT_LISTED'
  | 'UNAVAILABLE'
  | 'UNSUPPORTED'
  | 'LISTED';

export interface BlocklistProviderCheck {
  provider: string;
  target: string;
  status: BlocklistProviderStatus;
  observedAt: Date;
  detail: string | null;
}

export interface BlocklistLookupResult {
  configuredProviders: string[];
  results: BlocklistProviderCheck[];
  observedAt: Date;
  limitationNote: string;
}

export interface BlocklistProvider {
  checkDomain(domain: string, ips: string[]): Promise<BlocklistLookupResult>;
}
