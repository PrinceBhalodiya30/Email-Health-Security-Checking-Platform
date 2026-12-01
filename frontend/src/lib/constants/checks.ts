export interface CheckMetadata {
  checkType: string;
  label: string;
  recordHint: string;
  category: 'DELIVERY' | 'SECURITY';
  description: string;
}

export const DIAGNOSTIC_CHECKS: CheckMetadata[] = [
  {
    checkType: 'MX',
    label: 'MX Records',
    recordHint: 'MX @',
    category: 'DELIVERY',
    description:
      'Confirms mail exchanger routing and redundant hosts so customer replies and bounces are handled.',
  },
  {
    checkType: 'SPF',
    label: 'SPF Policy',
    recordHint: 'v=spf1 TXT',
    category: 'SECURITY',
    description:
      'Verifies authorized sending servers, DNS lookup limits (<= 10), and enforcement qualifier.',
  },
  {
    checkType: 'DKIM',
    label: 'DKIM Keys',
    recordHint: '_domainkey TXT',
    category: 'SECURITY',
    description:
      'Checks common mail-provider selectors for valid cryptographic public keys (never guesses missing keys).',
  },
  {
    checkType: 'DMARC',
    label: 'DMARC Policy',
    recordHint: '_dmarc TXT',
    category: 'SECURITY',
    description:
      'Verifies monitoring or enforcement (p=none, quarantine, reject) to stop storefront domain spoofing.',
  },
  {
    checkType: 'MTA_STS',
    label: 'MTA-STS',
    recordHint: '_mta-sts + HTTPS',
    category: 'DELIVERY',
    description:
      'Validates strict TLS transport policy DNS TXT record and reachable HTTPS policy file.',
  },
  {
    checkType: 'TLS_RPT',
    label: 'TLS-RPT',
    recordHint: '_smtp._tls TXT',
    category: 'DELIVERY',
    description:
      'Checks reporting configuration for external mail servers to notify you of TLS failures.',
  },
  {
    checkType: 'DNSSEC',
    label: 'DNSSEC',
    recordHint: 'Validating DoH',
    category: 'SECURITY',
    description:
      'Assesses cryptographic DNS signature validation when a validating DoH resolver is configured.',
  },
  {
    checkType: 'CAA',
    label: 'CAA Records',
    recordHint: 'CAA @',
    category: 'SECURITY',
    description:
      'Checks which Certificate Authorities are authorized to issue TLS certificates for your domain.',
  },
  {
    checkType: 'BLOCKLISTS',
    label: 'Blocklists',
    recordHint: 'DNSBL',
    category: 'DELIVERY',
    description:
      'Queries configured DNSBL providers for your mail-host IPs to detect reputation issues.',
  },
  {
    checkType: 'LOOKALIKE_DOMAINS',
    label: 'Lookalike Domains',
    recordHint: 'Typo / TLD sample',
    category: 'SECURITY',
    description:
      'Samples bounded typo and homoglyph variants for active DNS records indicating impersonation risk.',
  },
  {
    checkType: 'FORGOTTEN_SERVICES',
    label: 'Dangling DNS',
    recordHint: 'Subdomain CNAMEs',
    category: 'SECURITY',
    description:
      'Checks standard subdomains for CNAMEs pointing to NXDOMAIN targets (takeover risk).',
  },
  {
    checkType: 'DOMAIN_EXPIRY',
    label: 'Domain Expiry',
    recordHint: 'RDAP',
    category: 'SECURITY',
    description:
      'Checks domain registration expiration date via official RDAP bootstrap endpoints.',
  },
];

export const QUICK_TRY_DOMAINS = ['shopify.com', 'cloudflare.com', 'example.com'];
