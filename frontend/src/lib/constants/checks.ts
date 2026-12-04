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
      'Shows where your store receives incoming emails (like customer replies and order bounces) so messages never get lost.',
  },
  {
    checkType: 'SPF',
    label: 'SPF Policy',
    recordHint: 'v=spf1 TXT',
    category: 'SECURITY',
    description:
      'Lists which email services (like Shopify, Klaviyo, or Google) are allowed to send emails using your store domain.',
  },
  {
    checkType: 'DKIM',
    label: 'DKIM Keys',
    recordHint: '_domainkey TXT',
    category: 'SECURITY',
    description:
      'Adds a digital signature to your outgoing emails so Gmail and Outlook know the message truly came from your store.',
  },
  {
    checkType: 'DMARC',
    label: 'DMARC Policy',
    recordHint: '_dmarc TXT',
    category: 'SECURITY',
    description:
      'Tells inbox providers to block or quarantine fake phishing emails when scammers try to impersonate your store.',
  },
  {
    checkType: 'MTA_STS',
    label: 'MTA-STS',
    recordHint: '_mta-sts + HTTPS',
    category: 'DELIVERY',
    description:
      'Requires encrypted TLS connections when other mail servers deliver email to your domain, preventing eavesdropping.',
  },
  {
    checkType: 'TLS_RPT',
    label: 'TLS-RPT',
    recordHint: '_smtp._tls TXT',
    category: 'DELIVERY',
    description:
      'Provides an address where other mail servers can send alerts if encrypted email delivery to your store fails.',
  },
  {
    checkType: 'DNSSEC',
    label: 'DNSSEC',
    recordHint: 'Validating DoH',
    category: 'SECURITY',
    description:
      'Digitally signs your domain DNS records so attackers cannot secretly redirect your website or email traffic.',
  },
  {
    checkType: 'CAA',
    label: 'CAA Records',
    recordHint: 'CAA @',
    category: 'SECURITY',
    description:
      'Restricts which SSL certificate providers are allowed to issue HTTPS certificates for your store domain.',
  },
  {
    checkType: 'BLOCKLISTS',
    label: 'Blocklists',
    recordHint: 'DNSBL',
    category: 'DELIVERY',
    description:
      "Checks up to 3 of your mail servers' IPv4 addresses and up to 5 addresses written directly in your SPF record against the public spam blocklists we use. IPv6 is not checked.",
  },
  {
    checkType: 'LOOKALIKE_DOMAINS',
    label: 'Lookalike Domains',
    recordHint: 'Typo / TLD sample',
    category: 'SECURITY',
    description:
      'Checks a small sample of typo or alternate-ending domains (like .co or .net) to spot potential brand impersonation.',
  },
  {
    checkType: 'FORGOTTEN_SERVICES',
    label: 'Dangling DNS',
    recordHint: 'Subdomain CNAMEs',
    category: 'SECURITY',
    description:
      'Checks if old subdomains still point to deleted third-party services that attackers could claim and hijack.',
  },
  {
    checkType: 'DOMAIN_EXPIRY',
    label: 'Domain Expiry',
    recordHint: 'RDAP',
    category: 'SECURITY',
    description:
      'Checks when your domain registration expires so your storefront and store emails never go offline unexpectedly.',
  },
];

export const CHECK_METADATA_BY_TYPE: Record<string, CheckMetadata> =
  Object.fromEntries(DIAGNOSTIC_CHECKS.map((item) => [item.checkType, item]));

export const QUICK_TRY_DOMAINS = ['shopify.com', 'cloudflare.com', 'google.com'];
