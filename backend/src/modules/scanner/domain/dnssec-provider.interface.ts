export const DNSSEC_PROVIDER = Symbol('DNSSEC_PROVIDER');

export type DnssecValidationStatus =
  'SECURE' | 'INSECURE' | 'BOGUS' | 'INDETERMINATE' | 'UNCONFIGURED' | 'ERROR';

export interface DnssecLookupResult {
  status: DnssecValidationStatus;
  adFlag: boolean | null;
  source: string;
  observedAt: Date;
  reason: string | null;
}

export interface DnssecProvider {
  checkDnssec(domain: string): Promise<DnssecLookupResult>;
}
