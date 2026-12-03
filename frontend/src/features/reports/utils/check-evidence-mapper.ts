export interface LabelledEvidenceRow {
  label: string;
  value: string;
  monospace?: boolean;
  copyValue?: string;
  highlight?: 'error' | 'warn';
}

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function formatUkDate(raw: string): string {
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toLocaleDateString('en-GB');
}

function formatUkDateTime(raw: string): string {
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toLocaleString('en-GB');
}

const KNOWN_DNS_PROVIDERS: Array<{ pattern: RegExp; name: string }> = [
  { pattern: /(?:^|\.)cscdns\.(?:net|uk)$/i, name: 'CSC' },
  { pattern: /(?:^|\.)cloudflare\.com$/i, name: 'Cloudflare' },
  { pattern: /(?:^|\.)awsdns-\d+\./i, name: 'Amazon Route 53' },
  { pattern: /(?:^|\.)googledomains\.com$/i, name: 'Google Cloud DNS' },
  { pattern: /(?:^|\.)ns-cloud-[a-z0-9]+\.googledomains\.com$/i, name: 'Google Cloud DNS' },
  { pattern: /(?:^|\.)azure-dns\.(?:com|net|org|info)$/i, name: 'Microsoft Azure DNS' },
  { pattern: /(?:^|\.)domaincontrol\.com$/i, name: 'GoDaddy' },
  { pattern: /(?:^|\.)registrar-servers\.com$/i, name: 'Namecheap' },
  { pattern: /(?:^|\.)ultradns\.(?:com|net|org|co\.uk)$/i, name: 'UltraDNS' },
  { pattern: /(?:^|\.)akam\.net$/i, name: 'Akamai' },
  { pattern: /(?:^|\.)nsone\.net$/i, name: 'NS1' },
  { pattern: /(?:^|\.)digitalocean\.com$/i, name: 'DigitalOcean' },
  { pattern: /(?:^|\.)123-reg\.co\.uk$/i, name: '123 Reg' },
  { pattern: /(?:^|\.)fasthosts\.net\.uk$/i, name: 'Fasthosts' },
  { pattern: /(?:^|\.)ui-dns\.(?:com|org|de|biz)$/i, name: 'IONOS' },
];

function trimTrailingDots(value: string): string {
  let result = value.trim().toLowerCase();
  while (result.endsWith('.')) {
    result = result.slice(0, -1);
  }
  return result;
}

function extractRegistrableDomain(hostname: string): string | null {
  const cleaned = trimTrailingDots(hostname);
  if (!cleaned) return null;
  const parts = cleaned.split('.').filter(Boolean);
  if (parts.length <= 2) return cleaned;
  const lastTwo = parts.slice(-2).join('.');
  if (
    /^(?:co|org|net|gov|ac|ltd|plc|me)\.(?:uk)$/i.test(lastTwo) ||
    /^(?:com|net|org)\.(?:au|nz|br)$/i.test(lastTwo)
  ) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function describeDnsProvider(nameservers: string[]): string | null {
  const cleaned = nameservers.map(trimTrailingDots).filter(Boolean);
  if (cleaned.length === 0) return null;

  for (const ns of cleaned) {
    for (const entry of KNOWN_DNS_PROVIDERS) {
      if (entry.pattern.test(ns)) {
        return `DNS appears to be managed by ${entry.name}`;
      }
    }
  }

  const hostDomain = extractRegistrableDomain(cleaned[0]);
  return hostDomain ? `Nameservers are hosted at ${hostDomain}` : null;
}

export function sortRecommendationsBySeverity<T extends { severity: string }>(
  items: T[],
): T[] {
  return [...items].sort((a, b) => {
    const rankA = SEVERITY_ORDER[a.severity.toUpperCase()] ?? 99;
    const rankB = SEVERITY_ORDER[b.severity.toUpperCase()] ?? 99;
    return rankA - rankB;
  });
}

export function sanitizeSpfServiceName(name: string): string {
  const trimmed = name.trim();
  if (!trimmed || trimmed.includes('%{')) {
    return 'other service';
  }
  return trimmed;
}

function asString(val: unknown): string | null {
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : null;
}

function asBoolText(val: unknown): string | null {
  if (typeof val === 'boolean') {
    return val ? 'Yes' : 'No';
  }
  return null;
}

function asStringList(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  return val.filter(
    (v): v is string => typeof v === 'string' && v.trim().length > 0,
  );
}

function formatMxRecordEntry(item: unknown): string | null {
  if (!item || typeof item !== 'object') return null;
  const rec = item as { exchange?: unknown; priority?: unknown };
  const host = asString(rec.exchange);
  if (!host) return null;
  return typeof rec.priority === 'number'
    ? `${host} (priority ${rec.priority})`
    : host;
}

function buildMxResolutionRow(
  rawHostChecks: unknown,
  unresolvableHosts: unknown,
): LabelledEvidenceRow | null {
  if (!Array.isArray(rawHostChecks) || rawHostChecks.length === 0) return null;
  const checks = rawHostChecks.filter(
    (h): h is { exchange?: unknown; resolves?: unknown } =>
      Boolean(h) && typeof h === 'object',
  );
  if (checks.length === 0) return null;

  const resolvedCount = checks.filter((h) => h.resolves === true).length;
  if (resolvedCount === checks.length) return { label: 'Resolves', value: 'Yes' };
  if (resolvedCount === 0) return { label: 'Resolves', value: 'No' };

  const unresolvableFromList = asStringList(unresolvableHosts);
  const unresolvableFromChecks = checks
    .filter((h) => h.resolves !== true)
    .map((h) => asString(h.exchange))
    .filter((v): v is string => v !== null);
  const badHosts =
    unresolvableFromList.length > 0
      ? unresolvableFromList
      : unresolvableFromChecks;
  return {
    label: 'Resolves',
    value:
      badHosts.length > 0 ? `Some don't: ${badHosts.join(', ')}` : "Some don't",
  };
}

function mapMxEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  if (Array.isArray(ev.records) && ev.records.length > 0) {
    const formatted = ev.records
      .map(formatMxRecordEntry)
      .filter((v): v is string => v !== null);
    if (formatted.length > 0) {
      const joined = formatted.join(', ');
      rows.push({
        label: 'Mail servers',
        value: joined,
        monospace: true,
        copyValue: joined,
      });
    }
  }

  const resRow = buildMxResolutionRow(ev.hostChecks, ev.unresolvableHosts);
  if (resRow) rows.push(resRow);

  const provider = asString(ev.detectedMailProvider);
  if (provider) rows.push({ label: 'Mail provider', value: provider });
  const nullMx = asBoolText(ev.nullMx);
  if (nullMx) rows.push({ label: 'Null MX', value: nullMx });
  return rows;
}

function appendSpfSendersRows(
  ev: Record<string, unknown>,
  rows: LabelledEvidenceRow[],
): void {
  const senders = asStringList(ev.detectedSenders).map(sanitizeSpfServiceName);
  if (senders.length === 0) return;

  const uniqueSenders = Array.from(new Set(senders));
  rows.push({
    label: 'Services your SPF allows',
    value: uniqueSenders.join(', '),
  });
  if (!uniqueSenders.includes('other service')) return;

  const includes = asStringList(ev.includes);
  if (includes.length > 0) {
    rows.push({
      label: 'Included sender domains',
      value: includes.join(', '),
      monospace: true,
    });
  }
}

function formatSpfLookupsValue(
  totalLookupCount: number,
  truncatedAtLimit: unknown,
): string {
  if (truncatedAtLimit !== true) {
    return `Uses ${totalLookupCount} of 10 allowed lookups`;
  }
  return totalLookupCount < 10
    ? `We counted at least ${totalLookupCount} of 10 lookups; we stopped checking early.`
    : `Uses ${totalLookupCount} of 10 allowed lookups (limit reached)`;
}

function mapSpfEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const spfRecords = asStringList(ev.spfRecords);
  if (spfRecords.length > 0) {
    rows.push({
      label: 'Record',
      value: spfRecords.join(' | '),
      monospace: true,
      copyValue: spfRecords[0],
    });
  }
  appendSpfSendersRows(ev, rows);
  const managedSenders = Array.from(new Set(asStringList(ev.managedSenders)));
  if (managedSenders.length > 0) {
    rows.push({
      label: 'SPF management',
      value: `Managed by ${managedSenders.join(', ')} (the individual senders aren't visible here)`,
    });
  }
  const qualifier = asString(ev.allQualifier);
  if (qualifier) {
    rows.push({
      label: 'Ends with',
      value: qualifier.endsWith('all') ? qualifier : `${qualifier}all`,
      monospace: true,
    });
  }
  if (typeof ev.totalLookupCount === 'number') {
    rows.push({
      label: 'Lookups used',
      value: formatSpfLookupsValue(ev.totalLookupCount, ev.truncatedAtLimit),
    });
  }
  const redirect = asString(ev.redirectTarget);
  if (redirect) {
    rows.push({ label: 'Redirect', value: redirect, monospace: true });
  }
  return rows;
}

function mapDkimEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const foundList = Array.isArray(ev.foundSelectors) ? ev.foundSelectors : [];
  const names: string[] = [];
  const validStates: boolean[] = [];

  for (const item of foundList) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as { selector?: unknown; validKey?: unknown };
    const sel = asString(obj.selector);
    if (sel) names.push(sel);
    if (typeof obj.validKey === 'boolean') validStates.push(obj.validKey);
  }

  if (names.length > 0) {
    rows.push({
      label: 'Selectors found',
      value: names.join(', '),
      monospace: true,
    });
  }
  if (validStates.length > 0) {
    rows.push({
      label: 'Key valid',
      value: validStates.every(Boolean) ? 'Yes' : 'No',
    });
  }
  const tried = asStringList(ev.checkedSelectors);
  if (tried.length > 0) {
    rows.push({
      label: 'Selectors tried',
      value: tried.join(', '),
      monospace: true,
    });
  }
  return rows;
}

function mapDmarcEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const raw = asString(ev.raw);
  if (raw) {
    rows.push({
      label: 'Record',
      value: raw,
      monospace: true,
      copyValue: raw,
    });
  }
  const policy = asString(ev.policy);
  if (policy) {
    rows.push({ label: 'Policy (p)', value: policy, monospace: true });
  }
  const enforced = asBoolText(ev.enforced);
  if (enforced) {
    rows.push({ label: 'Enforced', value: enforced });
  }
  return rows;
}

function appendMtaStsPolicyRows(
  rawPolicy: unknown,
  rows: LabelledEvidenceRow[],
): void {
  if (!rawPolicy || typeof rawPolicy !== 'object' || Array.isArray(rawPolicy)) {
    return;
  }
  const policy = rawPolicy as { mode?: unknown; max_age?: unknown; mx?: unknown };
  const mode = asString(policy.mode);
  if (mode) {
    const modeText =
      mode.toLowerCase() === 'testing'
        ? 'testing (only reports problems and does not block)'
        : mode;
    rows.push({ label: 'Policy mode', value: modeText });
  }
  if (typeof policy.max_age === 'number') {
    const days = Math.round(policy.max_age / 86_400);
    rows.push({
      label: 'Policy lifetime',
      value: `${days} ${days === 1 ? 'day' : 'days'}`,
    });
  }
  const policyMx = asStringList(policy.mx);
  if (policyMx.length > 0) {
    rows.push({
      label: 'Mail servers listed in the policy',
      value: policyMx.join(', '),
      monospace: true,
    });
  }
}

function mapMtaStsEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const dnsTxt = asString(ev.dnsTxt);
  if (dnsTxt !== null || ev.dnsTxt === null) {
    rows.push({
      label: 'TXT record found',
      value: dnsTxt ?? 'No',
      monospace: Boolean(dnsTxt),
    });
  }
  const fetched = asBoolText(ev.policyFetched);
  if (fetched) rows.push({ label: 'Policy fetched', value: fetched });
  appendMtaStsPolicyRows(ev.policy, rows);
  return rows;
}

function mapTlsRptEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const record = asString(ev.record);
  if (record) {
    rows.push({
      label: 'Reporting record found',
      value: record,
      monospace: true,
    });
  } else if (Array.isArray(ev.records)) {
    rows.push({
      label: 'Reporting record found',
      value: ev.records.length > 0 ? 'Yes' : 'No',
    });
  }
  return rows;
}

function mapDnssecEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const status = asString(ev.status);
  if (status) {
    let labelValue = status;
    if (status === 'SECURE') labelValue = 'Signed and valid';
    else if (status === 'INSECURE') labelValue = 'Not signed';
    else if (status === 'BOGUS') labelValue = 'Signed but broken';
    rows.push({ label: 'DNSSEC status', value: labelValue });
  }
  return rows;
}

function mapCaaEvidence(ev: Record<string, unknown>): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  if (Array.isArray(ev.records)) {
    rows.push({
      label: 'Records found',
      value: String(ev.records.length),
    });
  }
  const issuers = asStringList(ev.issuers);
  if (issuers.length > 0) {
    const joined = issuers.join(', ');
    rows.push({
      label: 'Allowed issuers',
      value: joined,
      monospace: true,
      copyValue: joined,
    });
  }
  return rows;
}

function formatBlocklistStatus(status: unknown): {
  text: string;
  highlight?: 'error' | 'warn';
} {
  if (status === 'LISTED') {
    return { text: 'LISTED', highlight: 'error' };
  }
  if (status === 'NOT_LISTED') {
    return { text: 'Not listed' };
  }
  if (status === 'UNAVAILABLE') {
    return {
      text: "Couldn't check (provider unavailable)",
      highlight: 'warn',
    };
  }
  return { text: asString(status) ?? 'Unknown' };
}

function formatBlocklistTargetSource(source: unknown): string | null {
  if (source === 'MX') return 'mail server';
  if (source === 'SPF') return 'sending address in SPF';
  return null;
}

function formatBlocklistTargetDisplay(
  target: string | null,
  source: unknown,
): string | null {
  if (!target) return null;
  const targetSource = formatBlocklistTargetSource(source);
  return targetSource ? `${target} (${targetSource})` : target;
}

function mapBlocklistsEvidence(
  ev: Record<string, unknown>,
): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const providers = asStringList(ev.configuredProviders);
  if (providers.length > 0) {
    rows.push({
      label: 'Blocklists checked',
      value: `${providers.length} (${providers.join(', ')})`,
    });
  }

  let firstObservedAt: string | null = null;
  const results = Array.isArray(ev.results) ? ev.results : [];
  for (const r of results) {
    if (!r || typeof r !== 'object') continue;
    const obj = r as {
      provider?: unknown;
      target?: unknown;
      source?: unknown;
      status?: unknown;
      observedAt?: unknown;
    };
    firstObservedAt = firstObservedAt ?? asString(obj.observedAt);
    const provider = asString(obj.provider);
    if (!provider) continue;
    const statusInfo = formatBlocklistStatus(obj.status);
    const targetDisplay = formatBlocklistTargetDisplay(
      asString(obj.target),
      obj.source,
    );
    rows.push({
      label: provider,
      value: targetDisplay
        ? `${targetDisplay} — ${statusInfo.text}`
        : statusInfo.text,
      highlight: statusInfo.highlight,
    });
  }

  if (firstObservedAt) {
    rows.push({
      label: 'Checked at',
      value: formatUkDateTime(firstObservedAt),
    });
  }

  if (typeof ev.unavailableCount === 'number' && ev.unavailableCount > 0) {
    rows.push({
      label: 'Lists that were unavailable',
      value: String(ev.unavailableCount),
    });
  }

  return rows;
}

const LOOKALIKE_KIND_LABELS: Record<string, string> = {
  TYPO: 'typo',
  HOMOGLYPH: 'similar-looking character',
  TLD_SWAP: 'different ending',
  HYPHEN: 'hyphen added',
};

function mapLookalikeSignalRow(signal: unknown): LabelledEvidenceRow | null {
  if (!signal || typeof signal !== 'object') return null;
  const s = signal as {
    candidate?: unknown;
    kind?: unknown;
    hasA?: unknown;
    hasMx?: unknown;
    sharedDnsInfrastructure?: unknown;
  };
  const candidate = asString(s.candidate);
  if (!candidate) return null;

  const rawKind = asString(s.kind);
  const kindDesc = rawKind
    ? (LOOKALIKE_KIND_LABELS[rawKind.toUpperCase()] ?? rawKind)
    : null;
  const facts: string[] = [];
  if (s.hasA === true) facts.push('has a website address');
  if (s.hasMx === true) facts.push('can receive email');
  if (s.sharedDnsInfrastructure === true) {
    facts.push('shares hosting with your domain');
  }

  const details = [kindDesc, ...facts].filter((v): v is string => Boolean(v));
  return {
    label: candidate,
    value: details.length > 0 ? details.join(', ') : 'Active in DNS',
    monospace: true,
  };
}

function mapLookalikeEvidence(
  ev: Record<string, unknown>,
): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  if (typeof ev.sampledCount === 'number') {
    rows.push({
      label: 'Variations we tested',
      value: String(ev.sampledCount),
    });
  }

  if (Array.isArray(ev.activeSignals)) {
    rows.push({
      label: 'Similar domains found',
      value: String(ev.activeSignals.length),
    });
    for (const signal of ev.activeSignals.slice(0, 6)) {
      const row = mapLookalikeSignalRow(signal);
      if (row) rows.push(row);
    }
  }

  return rows;
}

function mapForgottenServicesEvidence(
  ev: Record<string, unknown>,
): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const subs = asStringList(ev.checkedSubdomains);
  if (subs.length > 0) {
    rows.push({
      label: 'Subdomains checked',
      value: subs.join(', '),
      monospace: true,
    });
  }
  if (Array.isArray(ev.suspectedDangling)) {
    rows.push({
      label: 'Suspected problems',
      value:
        ev.suspectedDangling.length === 0
          ? 'None'
          : String(ev.suspectedDangling.length),
    });
  }
  return rows;
}

function mapDomainExpiryEvidence(
  ev: Record<string, unknown>,
): LabelledEvidenceRow[] {
  const rows: LabelledEvidenceRow[] = [];
  const expiresOn = asString(ev.expiresAt ?? ev.expiryDate);
  if (expiresOn) {
    rows.push({
      label: 'Expires on',
      value: formatUkDate(expiresOn),
    });
  }
  if (typeof ev.daysRemaining === 'number') {
    rows.push({ label: 'Days remaining', value: String(ev.daysRemaining) });
  }
  const registrar = asString(ev.registrar);
  if (registrar) rows.push({ label: 'Registrar', value: registrar });
  return rows;
}

const CHECK_EVIDENCE_MAPPERS: Record<
  string,
  (ev: Record<string, unknown>) => LabelledEvidenceRow[]
> = {
  MX: mapMxEvidence,
  SPF: mapSpfEvidence,
  DKIM: mapDkimEvidence,
  DMARC: mapDmarcEvidence,
  MTA_STS: mapMtaStsEvidence,
  TLS_RPT: mapTlsRptEvidence,
  DNSSEC: mapDnssecEvidence,
  CAA: mapCaaEvidence,
  BLOCKLISTS: mapBlocklistsEvidence,
  LOOKALIKE_DOMAINS: mapLookalikeEvidence,
  FORGOTTEN_SERVICES: mapForgottenServicesEvidence,
  DOMAIN_EXPIRY: mapDomainExpiryEvidence,
};

export function mapCheckEvidence(
  checkType: string,
  evidence: Record<string, unknown> | null,
): LabelledEvidenceRow[] | null {
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) {
    return null;
  }
  const mapper = CHECK_EVIDENCE_MAPPERS[checkType];
  if (!mapper) {
    return null;
  }
  try {
    const rows = mapper(evidence);
    return rows.length > 0 ? rows : null;
  } catch {
    return null;
  }
}

export interface PlainEnglishSummary {
  tone: 'pass' | 'warn' | 'error' | 'info';
  headline: string;
  detail: string;
}

export function buildPlainEnglishSummary(input: {
  domain: string;
  isIntentionalNoEmailDomain: boolean;
  dkimUnassessed: boolean;
  mainRecommendations: Array<{ severity: string }>;
}): PlainEnglishSummary {
  if (input.isIntentionalNoEmailDomain) {
    return {
      tone: 'info',
      headline: 'This domain is set up not to send or receive email.',
      detail:
        'A Null MX record tells mail servers not to accept email for this domain.',
    };
  }

  const urgentCount = input.mainRecommendations.filter(
    (r) => r.severity === 'CRITICAL' || r.severity === 'HIGH',
  ).length;
  const totalCount = input.mainRecommendations.length;

  if (totalCount === 0) {
    return {
      tone: 'pass',
      headline: `Email for ${input.domain} is well protected. Nothing urgent to fix.`,
      detail: input.dkimUnassessed
        ? `Core email protections for ${input.domain} look strong. DKIM could not be checked automatically without a selector or test email.`
        : `Email delivery and anti-spoofing checks for ${input.domain} are in good shape.`,
    };
  }

  if (urgentCount > 0) {
    return {
      tone: 'error',
      headline:
        urgentCount === 1
          ? '1 urgent thing to fix first'
          : `${urgentCount} urgent things to fix first`,
      detail: `Fixing high-priority issues helps stop scammers impersonating ${input.domain} and keeps customer emails out of spam.`,
    };
  }

  const improvementText =
    totalCount === 1 ? '1 improvement' : `${totalCount} improvements`;
  return {
    tone: 'warn',
    headline:
      totalCount === 1
        ? '1 thing worth tightening up'
        : `${totalCount} things worth tightening up`,
    detail: `Email sending and receiving for ${input.domain} works, with ${improvementText} listed in Top fixes below.`,
  };
}

export interface SpoofRiskExample {
  fromAddress: string;
  subject: string;
  body: string;
  reason: string;
}

export function getSpoofRiskExample(
  domain: string,
  checks: Array<{
    checkType: string;
    status: string;
    evidenceSummary: Record<string, unknown> | null;
  }>,
  isIntentionalNoEmailDomain: boolean,
): SpoofRiskExample | null {
  if (isIntentionalNoEmailDomain) return null;

  const dmarc = checks.find((c) => c.checkType === 'DMARC');
  const spf = checks.find((c) => c.checkType === 'SPF');

  const dmarcTags =
    dmarc?.evidenceSummary?.tags &&
    typeof dmarc.evidenceSummary.tags === 'object'
      ? (dmarc.evidenceSummary.tags as Record<string, unknown>)
      : null;
  const dmarcPolicy =
    typeof dmarcTags?.p === 'string' ? dmarcTags.p.toLowerCase() : null;

  let reason: string | null = null;
  if (dmarc?.status === 'FAIL') {
    reason = `Because ${domain} has no active DMARC policy, receiving inboxes don't know to block fake emails using your domain name.`;
  } else if (dmarc?.status === 'WARNING' && dmarcPolicy === 'none') {
    reason = `Because ${domain}'s DMARC policy is set to monitoring only (p=none), fake emails using your domain can still land in customer inboxes.`;
  } else if (spf?.status === 'FAIL') {
    reason = `Because ${domain}'s SPF check failed, attackers can more easily forge emails pretending to come from your domain.`;
  }

  if (!reason) return null;

  return {
    fromAddress: `orders@${domain}`,
    subject: 'Urgent: Updated bank details for your order',
    body: 'Hi, our payment account has changed. Please transfer £420.00 to our new sort code before 5pm today so we can dispatch your order.',
    reason,
  };
}

const DNS_HOST_STEPS: Record<string, string> = {
  CSC: 'Log in to your CSC DomainManager portal → open DNS Zone for this domain → Add Record (or request the update through your CSC administrator).',
  Cloudflare:
    'Log in to Cloudflare → select your domain → go to DNS → Records → click Add record.',
  'Amazon Route 53':
    'Open AWS Route 53 → Hosted zones → select your domain → click Create record.',
  'Google Cloud DNS':
    'Open Google Cloud Console → Network Services → Cloud DNS → select your zone → click Add standard.',
  'Microsoft Azure DNS':
    'Open Azure Portal → DNS zones → select your domain → click + Record set.',
  GoDaddy:
    'Log in to GoDaddy → My Products → select DNS next to your domain → click Add New Record.',
  Namecheap:
    'Log in to Namecheap → Domain List → Manage → Advanced DNS → click Add New Record.',
  '123 Reg':
    'Log in to 123 Reg → Control Panel → Manage DNS → Advanced DNS → add a new record.',
  Fasthosts:
    'Log in to Fasthosts → Domains → select your domain → Configure Advanced DNS → Add Record.',
  IONOS:
    'Log in to IONOS → Domains & SSL → select your domain → DNS → click Add Record.',
};

export function getDnsHostInstructions(nameservers: string[]): {
  provider: string | null;
  steps: string;
} {
  const cleaned = nameservers.map(trimTrailingDots).filter(Boolean);

  for (const ns of cleaned) {
    for (const entry of KNOWN_DNS_PROVIDERS) {
      if (entry.pattern.test(ns)) {
        return {
          provider: entry.name,
          steps:
            DNS_HOST_STEPS[entry.name] ??
            `Log in to ${entry.name} → open DNS records for this domain → add the record below.`,
        };
      }
    }
  }

  const hostDomain = cleaned[0]
    ? extractRegistrableDomain(cleaned[0])
    : null;
  return {
    provider: hostDomain,
    steps: hostDomain
      ? `Log in to your DNS host (${hostDomain}) → open DNS settings for this domain → add the record below.`
      : 'Log in to your domain registrar or DNS host → open DNS settings → add the record below.',
  };
}

export interface SuggestedDnsRecord {
  recordType: string;
  host: string;
  value: string;
}

function suggestDmarcRecord(
  check: {
    status: string;
    evidenceSummary: Record<string, unknown> | null;
  },
  domain: string,
): SuggestedDnsRecord | null {
  const tags =
    check.evidenceSummary?.tags &&
    typeof check.evidenceSummary.tags === 'object'
      ? (check.evidenceSummary.tags as Record<string, unknown>)
      : null;
  const policy = typeof tags?.p === 'string' ? tags.p.toLowerCase() : null;
  if (check.status === 'FAIL' || !policy) {
    return {
      recordType: 'TXT',
      host: '_dmarc',
      value: `v=DMARC1; p=none; rua=mailto:dmarc@${domain}`,
    };
  }
  if (policy === 'none') {
    return {
      recordType: 'TXT',
      host: '_dmarc',
      value: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}`,
    };
  }
  return null;
}

function suggestSpfRecord(
  evidenceSummary: Record<string, unknown> | null,
): SuggestedDnsRecord | null {
  const spfRecords = asStringList(evidenceSummary?.spfRecords);
  if (spfRecords.length === 0) {
    return { recordType: 'TXT', host: '@', value: 'v=spf1 ~all' };
  }
  if (spfRecords.length === 1 && /\s[+?~-]?all\b/i.test(spfRecords[0])) {
    const updated = spfRecords[0].replace(/\s[+?]?all\b/i, ' ~all');
    if (updated !== spfRecords[0]) {
      return { recordType: 'TXT', host: '@', value: updated };
    }
  }
  return null;
}

export function getSuggestedDnsRecord(
  affectedCheck: string,
  domain: string,
  checks: Array<{
    checkType: string;
    status: string;
    evidenceSummary: Record<string, unknown> | null;
  }>,
): SuggestedDnsRecord | null {
  const check = checks.find((c) => c.checkType === affectedCheck);
  if (!check) return null;

  if (affectedCheck === 'DMARC') return suggestDmarcRecord(check, domain);
  if (affectedCheck === 'SPF') return suggestSpfRecord(check.evidenceSummary);
  if (check.status === 'PASS') return null;

  const staticSuggestions: Record<string, SuggestedDnsRecord> = {
    TLS_RPT: {
      recordType: 'TXT',
      host: '_smtp._tls',
      value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}`,
    },
    MTA_STS: {
      recordType: 'TXT',
      host: '_mta-sts',
      value: 'v=STSv1; id=20260101T000000',
    },
    CAA: {
      recordType: 'CAA',
      host: '@',
      value: '0 issue "letsencrypt.org"',
    },
  };
  return staticSuggestions[affectedCheck] ?? null;
}
