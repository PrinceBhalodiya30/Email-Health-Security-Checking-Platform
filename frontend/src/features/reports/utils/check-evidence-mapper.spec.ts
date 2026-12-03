import { mapCheckEvidence } from './check-evidence-mapper';

describe('mapCheckEvidence contract tests (real scan fixtures + edge cases)', () => {
  it('maps real shopify.com evidence for all 12 check types without empty panels where data exists', () => {
    const mxRows = mapCheckEvidence('MX', {
      nullMx: false,
      records: [
        { type: 'MX', exchange: 'aspmx.l.google.com', priority: 1 },
        { type: 'MX', exchange: 'alt2.aspmx.l.google.com', priority: 5 },
      ],
      hostChecks: [
        { exchange: 'aspmx.l.google.com', resolves: true },
        { exchange: 'alt2.aspmx.l.google.com', resolves: true },
      ],
      unresolvableHosts: [],
      detectedMailProvider: 'Google Workspace',
      singleMxResilienceAdvisory: false,
    });
    expect(mxRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Mail servers', copyValue: expect.any(String) }),
        expect.objectContaining({ label: 'Resolves', value: 'Yes' }),
        expect.objectContaining({ label: 'Mail provider', value: 'Google Workspace' }),
        expect.objectContaining({ label: 'Null MX', value: 'No' }),
      ]),
    );

    const spfRows = mapCheckEvidence('SPF', {
      spfRecords: [
        'v=spf1 include:_spf.google.com include:mail.zendesk.com include:sendgrid.net ~all',
      ],
      allQualifier: '~',
      detectedSenders: ['Google Workspace', 'Zendesk', 'SendGrid'],
      totalLookupCount: 4,
      truncatedAtLimit: false,
      redirectTarget: null,
    });
    expect(spfRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Record', copyValue: expect.stringContaining('v=spf1') }),
        expect.objectContaining({ label: 'Services your SPF allows', value: 'Google Workspace, Zendesk, SendGrid' }),
        expect.objectContaining({ label: 'Ends with', value: '~all' }),
        expect.objectContaining({ label: 'Lookups used', value: 'Uses 4 of 10 allowed lookups' }),
      ]),
    );

    const dkimRows = mapCheckEvidence('DKIM', {
      foundSelectors: [{ selector: 'google', validKey: true }],
      checkedSelectors: ['google', 'default'],
    });
    expect(dkimRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Selectors found', value: 'google' }),
        expect.objectContaining({ label: 'Key valid', value: 'Yes' }),
        expect.objectContaining({ label: 'Selectors tried', value: 'google, default' }),
      ]),
    );

    const dmarcRows = mapCheckEvidence('DMARC', {
      raw: 'v=DMARC1; p=reject; rua=mailto:dmarc@shopify.com',
      policy: 'reject',
      enforced: true,
    });
    expect(dmarcRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Record', copyValue: 'v=DMARC1; p=reject; rua=mailto:dmarc@shopify.com' }),
        expect.objectContaining({ label: 'Policy (p)', value: 'reject' }),
        expect.objectContaining({ label: 'Enforced', value: 'Yes' }),
      ]),
    );

    const mtaRows = mapCheckEvidence('MTA_STS', {
      dnsTxt: null,
      policyFetched: false,
    });
    expect(mtaRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'TXT record found', value: 'No' }),
        expect.objectContaining({ label: 'Policy fetched', value: 'No' }),
      ]),
    );

    const tlsRows = mapCheckEvidence('TLS_RPT', {
      records: [],
      otherTxtRecordCount: 2,
    });
    expect(tlsRows).toEqual([
      { label: 'Reporting record found', value: 'No' },
    ]);

    const dnssecRows = mapCheckEvidence('DNSSEC', {
      adFlag: false,
      status: 'INSECURE',
    });
    expect(dnssecRows).toEqual([
      { label: 'DNSSEC status', value: 'Not signed' },
    ]);

    const caaRows = mapCheckEvidence('CAA', {
      records: [{ issue: 'pki.goog', critical: 0 }],
      issuers: ['pki.goog'],
    });
    expect(caaRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Records found', value: '1' }),
        expect.objectContaining({ label: 'Allowed issuers', value: 'pki.goog' }),
      ]),
    );

    const blocklistsRows = mapCheckEvidence('BLOCKLISTS', {
      configuredProviders: ['bl.spamcop.net', 'zen.spamhaus.org'],
      unavailableCount: 0,
      results: [
        {
          provider: 'bl.spamcop.net',
          target: '173.194.41.26',
          status: 'NOT_LISTED',
          observedAt: '2026-12-03T07:27:44.545Z',
          detail: null,
        },
      ],
    });
    expect(blocklistsRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Blocklists checked', value: '2 (bl.spamcop.net, zen.spamhaus.org)' }),
        expect.objectContaining({ label: 'bl.spamcop.net', value: '173.194.41.26 — Not listed' }),
        expect.objectContaining({ label: 'Checked at' }),
      ]),
    );
    expect(blocklistsRows?.some((r) => r.label === 'Lists that were unavailable')).toBe(false);

    const lookalikeRows = mapCheckEvidence('LOOKALIKE_DOMAINS', {
      sampledCount: 5,
      activeSignals: [
        {
          candidate: 'shopifys.com',
          kind: 'TYPO',
          hasA: false,
          hasMx: true,
          sharedDnsInfrastructure: false,
        },
        {
          candidate: 'shopify.net',
          kind: 'TLD_SWAP',
          hasA: false,
          hasMx: true,
          sharedDnsInfrastructure: true,
        },
      ],
      potentialImpersonationCount: 2,
    });
    expect(lookalikeRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Variations we tested', value: '5' }),
        expect.objectContaining({ label: 'Similar domains found', value: '2' }),
        expect.objectContaining({ label: 'shopifys.com', value: 'typo, can receive email' }),
        expect.objectContaining({
          label: 'shopify.net',
          value: 'different ending, can receive email, shares hosting with your domain',
        }),
      ]),
    );

    const forgottenRows = mapCheckEvidence('FORGOTTEN_SERVICES', {
      checkedSubdomains: ['www.shopify.com', 'mail.shopify.com'],
      suspectedDangling: [],
    });
    expect(forgottenRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Subdomains checked', value: 'www.shopify.com, mail.shopify.com' }),
        expect.objectContaining({ label: 'Suspected problems', value: 'None' }),
      ]),
    );

    const expiryRows = mapCheckEvidence('DOMAIN_EXPIRY', {
      expiresAt: '2027-03-11T04:00:00.000Z',
      daysRemaining: 98,
      registrar: 'MarkMonitor Inc.',
    });
    expect(expiryRows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Expires on' }),
        expect.objectContaining({ label: 'Days remaining', value: '98' }),
        expect.objectContaining({ label: 'Registrar', value: 'MarkMonitor Inc.' }),
      ]),
    );
  });

  it('handles BLOCKLISTS LISTED, NOT_LISTED, UNAVAILABLE, and unavailableCount > 0', () => {
    const rows = mapCheckEvidence('BLOCKLISTS', {
      configuredProviders: ['bl.spamcop.net', 'zen.spamhaus.org', 'b.barracudacentral.org'],
      unavailableCount: 1,
      results: [
        { provider: 'bl.spamcop.net', target: '198.51.100.1', status: 'LISTED', observedAt: '2026-12-03T07:00:00.000Z' },
        { provider: 'zen.spamhaus.org', target: '198.51.100.1', status: 'NOT_LISTED', observedAt: '2026-12-03T07:00:00.000Z' },
        { provider: 'b.barracudacentral.org', target: '198.51.100.1', status: 'UNAVAILABLE', observedAt: '2026-12-03T07:00:00.000Z' },
      ],
    });
    expect(rows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'bl.spamcop.net', value: '198.51.100.1 — LISTED', highlight: 'error' }),
        expect.objectContaining({ label: 'zen.spamhaus.org', value: '198.51.100.1 — Not listed' }),
        expect.objectContaining({ label: 'b.barracudacentral.org', value: "198.51.100.1 — Couldn't check (provider unavailable)", highlight: 'warn' }),
        expect.objectContaining({ label: 'Lists that were unavailable', value: '1' }),
      ]),
    );
  });

  it('handles MX partial hostChecks resolution, LOOKALIKE missing kind, DNSSEC SECURE/BOGUS, and MTA-STS policy', () => {
    const mxPartial = mapCheckEvidence('MX', {
      hostChecks: [
        { exchange: 'mx1.example.com', resolves: true },
        { exchange: 'mx2.example.com', resolves: false },
      ],
      unresolvableHosts: ['mx2.example.com'],
    });
    expect(mxPartial).toEqual([
      { label: 'Resolves', value: "Some don't: mx2.example.com" },
    ]);

    const lookalikeNoKind = mapCheckEvidence('LOOKALIKE_DOMAINS', {
      sampledCount: 4,
      activeSignals: [
        { candidate: 'example.co', hasA: false, hasMx: true, sharedDnsInfrastructure: false },
      ],
    });
    expect(lookalikeNoKind).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'example.co', value: 'can receive email' }),
      ]),
    );

    expect(mapCheckEvidence('DNSSEC', { status: 'SECURE' })).toEqual([
      { label: 'DNSSEC status', value: 'Signed and valid' },
    ]);
    expect(mapCheckEvidence('DNSSEC', { status: 'BOGUS' })).toEqual([
      { label: 'DNSSEC status', value: 'Signed but broken' },
    ]);

    const mtaWithPolicy = mapCheckEvidence('MTA_STS', {
      dnsTxt: 'v=STSv1; id=20261203',
      policyFetched: true,
      policy: {
        version: 'STSv1',
        mode: 'testing',
        max_age: 604800,
        mx: ['mail.example.com'],
      },
    });
    expect(mtaWithPolicy).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ label: 'Policy mode', value: 'testing (only reports problems and does not block)' }),
        expect.objectContaining({ label: 'Policy lifetime', value: '7 days' }),
        expect.objectContaining({ label: 'Mail servers listed in the policy', value: 'mail.example.com' }),
      ]),
    );
  });
});
