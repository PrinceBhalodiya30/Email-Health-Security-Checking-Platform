'use client';

import {
  AlertCircle,
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Globe,
  Info,
  Printer,
  Server,
} from 'lucide-react';
import { ReactNode, useState } from 'react';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { CHECK_METADATA_BY_TYPE } from '@/lib/constants/checks';
import {
  buildPlainEnglishSummary,
  describeDnsProvider,
  getDnsHostInstructions,
  getSpoofRiskExample,
  getSuggestedDnsRecord,
  mapCheckEvidence,
  sortRecommendationsBySeverity,
} from '@/features/reports/utils/check-evidence-mapper';
import {
  DomainBasicsSummary,
  PublicScanCheck,
  PublicScanReportResponse,
} from '@/types/public-scan';

const EXTRA_PROTECTION_CHECK_TYPES = new Set([
  'CAA',
  'DNSSEC',
  'MTA_STS',
  'TLS_RPT',
]);

const MAIN_FIX_CHECK_TYPES = new Set([
  'SPF',
  'DKIM',
  'DMARC',
  'MX',
  'DOMAIN_EXPIRY',
  'BLOCKLISTS',
  'FORGOTTEN_SERVICES',
]);

function gradeBadgeClasses(grade: string | null): string {
  switch (grade) {
    case 'A':
      return 'bg-pass-container text-on-pass-container';
    case 'B':
    case 'C':
      return 'bg-warn-container text-on-warn-container';
    case 'D':
    case 'E':
    case 'F':
      return 'bg-error-container text-on-error-container';
    default:
      return 'bg-surface-muted text-on-surface-muted';
  }
}

function formatCheckScore(
  score: number | null,
  maxScore: number | null,
  status?: string,
): string {
  if (status?.toUpperCase() === 'INFO') {
    return 'Not scored';
  }
  if (score !== null && maxScore !== null) {
    return `${score}/${maxScore}`;
  }
  if (maxScore !== null) {
    return `—/${maxScore}`;
  }
  return '—';
}

async function copyTextSafely(text: string): Promise<boolean> {
  try {
    if (!navigator.clipboard?.writeText) {
      return false;
    }
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function CopyTextButton({
  text,
  label = 'Copy',
  compact = false,
}: Readonly<{ text: string; label?: string; compact?: boolean }>) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);

  const handleCopy = async () => {
    setCopyError(null);
    const ok = await copyTextSafely(text);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } else {
      setCopyError('Copy failed. Select and copy manually.');
    }
  };

  if (compact) {
    return (
      <div className="inline-flex flex-col items-end gap-1 print:hidden">
        <button
          type="button"
          onClick={() => void handleCopy()}
          aria-label={label}
          title={copied ? 'Copied' : label}
          className="relative inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-on-surface-muted transition-colors after:absolute after:-inset-1.5 hover:bg-surface-muted hover:text-on-surface"
        >
          {copied ? (
            <Check className="h-4 w-4 text-pass" aria-hidden="true" />
          ) : (
            <Copy className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
        {copyError && (
          <span role="alert" className="text-[11px] text-error">
            {copyError}
          </span>
        )}
      </div>
    );
  }

  return (
    <div className="inline-flex flex-col items-end gap-1 print:hidden">
      <button
        type="button"
        onClick={() => void handleCopy()}
        aria-label={label}
        className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md border border-outline bg-surface px-2.5 py-1 text-[11px] font-semibold text-on-surface transition-colors hover:bg-surface-subtle"
      >
        {copied ? (
          <Check className="h-3.5 w-3.5 text-pass" aria-hidden="true" />
        ) : (
          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
        )}
        <span>{copied ? 'Copied' : 'Copy'}</span>
      </button>
      {copyError && (
        <span role="alert" className="text-[11px] text-error">
          {copyError}
        </span>
      )}
    </div>
  );
}

function AccordionChevron({
  open,
  openLabel = 'Hide',
  closedLabel = 'Show',
}: Readonly<{ open: boolean; openLabel?: string; closedLabel?: string }>) {
  return (
    <span className="inline-flex shrink-0 items-center gap-0.5 text-[11px] font-semibold text-on-surface-muted print:hidden">
      <span>{open ? openLabel : closedLabel}</span>
      {open ? (
        <ChevronUp className="h-4 w-4" aria-hidden="true" />
      ) : (
        <ChevronDown className="h-4 w-4" aria-hidden="true" />
      )}
    </span>
  );
}

function severityLabel(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'Critical';
    case 'HIGH':
      return 'High';
    case 'MEDIUM':
      return 'Medium';
    default:
      return 'Low';
  }
}

function RecommendationSeverityBadge({
  severity,
  subtle = false,
}: Readonly<{ severity: string; subtle?: boolean }>) {
  const normalized = severity.toUpperCase();
  const label = severityLabel(normalized);

  if (subtle) {
    return (
      <span className="inline-flex shrink-0 items-center rounded-full bg-surface-muted px-2 py-0.5 text-[11px] font-semibold uppercase tracking-[0.3px] whitespace-nowrap text-on-surface-muted">
        {label}
      </span>
    );
  }

  let container = 'bg-surface-muted text-on-surface-muted';
  if (normalized === 'CRITICAL' || normalized === 'HIGH') {
    container = 'bg-error-container text-on-error-container';
  } else if (normalized === 'MEDIUM') {
    container = 'bg-warn-container text-on-warn-container';
  }

  return (
    <span
      className={`inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-[0.3px] whitespace-nowrap ${container}`}
    >
      {label}
    </span>
  );
}

function formatWebAddressSummary(ipv4: string[], ipv6: string[]) {
  const parts: string[] = [];
  if (ipv4.length > 0) parts.push(`${ipv4.length} IPv4`);
  if (ipv6.length > 0) parts.push(`${ipv6.length} IPv6`);
  const badge = parts.length > 0 ? parts.join(' + ') : 'No A/AAAA';

  let description = 'No web A or AAAA records were found at the root domain.';
  if (ipv4.length > 0 && ipv6.length > 0) {
    description =
      'Your storefront resolves over both modern IPv6 and standard IPv4 networks.';
  } else if (ipv4.length > 0) {
    description = 'Your storefront resolves over standard IPv4.';
  } else if (ipv6.length > 0) {
    description = 'Your storefront resolves over IPv6.';
  }

  return { badge, description };
}

function formatNameserverSummary(nameservers: string[]) {
  const count = nameservers.length;
  const badge = `${count} ${count === 1 ? 'nameserver' : 'nameservers'}`;

  let description = 'No nameserver records were returned for this domain.';
  if (count >= 2) {
    description = `Served by ${count} nameservers so one failing won't take your domain offline.`;
  } else if (count === 1) {
    description =
      'Only 1 nameserver found — if it goes offline, your website and email will stop resolving.';
  }

  return { badge, description };
}

function DomainBasicsSection({
  basics,
}: Readonly<{ basics: DomainBasicsSummary }>) {
  const [showWebDetails, setShowWebDetails] = useState(false);
  const [showNsDetails, setShowNsDetails] = useState(false);

  const web = formatWebAddressSummary(basics.ipv4, basics.ipv6);
  const ns = formatNameserverSummary(basics.nameservers);
  const dnsProviderNote = describeDnsProvider(basics.nameservers);
  const hasWebRecords = basics.ipv4.length > 0 || basics.ipv6.length > 0;
  const hasNsRecords = basics.nameservers.length > 0;

  return (
    <section aria-labelledby="domain-basics-heading" className="flex flex-col gap-3">
      <div className="flex flex-col gap-0.5">
        <h2
          id="domain-basics-heading"
          className="text-[18px] font-semibold leading-[26px] text-on-surface"
        >
          Domain Basics
        </h2>
        <p className="text-[13px] text-on-surface-muted">
          Informational only — not included in your email score
        </p>
      </div>

      <div className="grid grid-cols-1 items-stretch gap-5 md:grid-cols-2">
        <article className="flex h-full flex-col justify-between gap-3 rounded-2xl border border-outline-subtle bg-surface p-5">
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Globe className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
                <h3 className="text-[15px] font-semibold text-on-surface">
                  Web address
                </h3>
              </div>
              <span className="whitespace-nowrap rounded-full bg-surface-muted px-2.5 py-0.5 font-mono text-[12px] text-on-surface-subtle">
                {web.badge}
              </span>
            </div>
            <p className="text-[13px] text-on-surface-subtle">
              {web.description}
            </p>
          </div>
          {hasWebRecords && (
            <div>
              <button
                type="button"
                aria-expanded={showWebDetails}
                onClick={() => setShowWebDetails((prev) => !prev)}
                className="cursor-pointer text-[12px] font-semibold text-primary hover:text-primary-hover print:hidden"
              >
                {showWebDetails ? 'Hide details' : 'Show details'}
              </button>
              <div
                className={
                  showWebDetails
                    ? 'mt-2 border-t border-outline-subtle pt-2 font-mono text-[12px] text-on-surface-muted'
                    : 'mt-2 hidden border-t border-outline-subtle pt-2 font-mono text-[12px] text-on-surface-muted print:block'
                }
              >
                {basics.ipv4.length > 0 && `A: ${basics.ipv4.join(', ')}`}
                {basics.ipv4.length > 0 && basics.ipv6.length > 0 && ' • '}
                {basics.ipv6.length > 0 && `AAAA: ${basics.ipv6.join(', ')}`}
              </div>
            </div>
          )}
        </article>

        <article className="flex h-full flex-col justify-between gap-3 rounded-2xl border border-outline-subtle bg-surface p-5">
          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <Server className="h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
                <h3 className="text-[15px] font-semibold text-on-surface">
                  Nameservers
                </h3>
              </div>
              <span className="whitespace-nowrap rounded-full bg-surface-muted px-2.5 py-0.5 font-mono text-[12px] text-on-surface-subtle">
                {ns.badge}
              </span>
            </div>
            <p className="text-[13px] text-on-surface-subtle">
              {dnsProviderNote ?? ns.description}
            </p>
          </div>
          {hasNsRecords && (
            <div>
              <button
                type="button"
                aria-expanded={showNsDetails}
                onClick={() => setShowNsDetails((prev) => !prev)}
                className="cursor-pointer text-[12px] font-semibold text-primary hover:text-primary-hover print:hidden"
              >
                {showNsDetails ? 'Hide details' : 'Show details'}
              </button>
              <div
                className={
                  showNsDetails
                    ? 'mt-2 break-all border-t border-outline-subtle pt-2 font-mono text-[12px] text-on-surface-muted'
                    : 'mt-2 hidden break-all border-t border-outline-subtle pt-2 font-mono text-[12px] text-on-surface-muted print:block'
                }
              >
                {basics.nameservers.join(', ')}
              </div>
            </div>
          )}
        </article>
      </div>
    </section>
  );
}

const DKIM_UNASSESSED_MESSAGE =
  "We couldn't check DKIM automatically. Each email system uses its own name for its signature, and we didn't find a common one.";
const DKIM_UNASSESSED_DETAIL =
  'Your email system or host can tell you the name. A test email will be able to check it for you.';
const LOOKALIKE_NEXT_STEP =
  "We can't tell who owns these domains. If you don't own them, ask your registrar or a professional what to do. Similar domains are common and not always a threat.";

function getEvidenceHighlightClass(highlight?: 'error' | 'warn'): string {
  if (highlight === 'error') return 'font-bold text-error';
  if (highlight === 'warn') return 'font-semibold text-warn';
  return 'text-on-surface';
}

function CheckEvidenceList({
  evidenceRows,
  observedValue,
}: Readonly<{
  evidenceRows: ReturnType<typeof mapCheckEvidence>;
  observedValue: string | null;
}>) {
  const hasRows = Boolean(evidenceRows && evidenceRows.length > 0);
  if (!observedValue && !hasRows) return null;

  return (
    <div className="space-y-2">
      {observedValue && !hasRows && (
        <p className="overflow-x-auto rounded-xl bg-surface p-3 font-mono text-[12px] text-on-surface">
          {observedValue}
        </p>
      )}
      {evidenceRows && evidenceRows.length > 0 && (
        <dl className="divide-y divide-outline-subtle overflow-hidden rounded-xl bg-surface">
          {evidenceRows.map((row, idx) => (
            <div
              key={`${row.label}-${idx}`}
              className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4"
            >
              <dt className="shrink-0 text-[13px] text-on-surface-muted sm:w-48">
                {row.label}
              </dt>
              <dd className="flex min-w-0 flex-1 items-center justify-end gap-2">
                <span
                  className={`min-w-0 flex-1 break-words text-[13px] sm:text-right ${getEvidenceHighlightClass(
                    row.highlight,
                  )} ${row.monospace ? 'overflow-x-auto font-mono text-[12px]' : ''}`}
                >
                  {row.value}
                </span>
                {row.copyValue && (
                  <CopyTextButton
                    text={row.copyValue}
                    label={`Copy ${row.label}`}
                    compact
                  />
                )}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function getCheckScoreColorClass(status?: string): string {
  if (status === 'FAIL' || status === 'ERROR') return 'text-error';
  if (status === 'SKIPPED' || status === 'NOT_ASSESSED') {
    return 'text-on-surface-muted';
  }
  return 'text-on-surface';
}

function CheckRow({
  check,
  expanded,
  onToggle,
}: Readonly<{
  check: PublicScanCheck;
  expanded: boolean;
  onToggle: () => void;
}>) {
  const [activeTab, setActiveTab] = useState<'summary' | 'raw'>('summary');
  const scoreDisplay = formatCheckScore(
    check.score,
    check.maxScore,
    check.status,
  );
  const meta = CHECK_METADATA_BY_TYPE[check.checkType];
  const isDkimUnassessed =
    check.checkType === 'DKIM' &&
    (check.status === 'SKIPPED' || check.status === 'NOT_ASSESSED');
  const isLookalikeInfo =
    check.checkType === 'LOOKALIKE_DOMAINS' && check.status === 'INFO';

  const summaryText = isDkimUnassessed
    ? DKIM_UNASSESSED_MESSAGE
    : (check.summary ?? 'No summary available.');

  const evidenceRows = mapCheckEvidence(check.checkType, check.evidenceSummary);
  const hasRawEvidence = Boolean(
    check.evidenceSummary && Object.keys(check.evidenceSummary).length > 0,
  );

  const limitationFromEvidence =
    typeof check.evidenceSummary?.limitation === 'string' &&
    check.evidenceSummary.limitation.trim().length > 0
      ? check.evidenceSummary.limitation.trim()
      : null;

  const unconfirmedNotes = [
    check.errorReason,
    limitationFromEvidence,
    isDkimUnassessed ? DKIM_UNASSESSED_DETAIL : null,
  ].filter((v, idx, arr): v is string => Boolean(v) && arr.indexOf(v) === idx);

  const scoreColorClass = getCheckScoreColorClass(check.status);

  return (
    <div>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="flex w-full cursor-pointer items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-surface-subtle"
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <div className="flex items-center gap-2.5">
            <span className="text-[15px] font-semibold text-on-surface">
              {meta?.label ?? check.checkType}
            </span>
            <StatusBadge status={check.status} />
          </div>
          <p className="line-clamp-2 break-words text-[13px] text-on-surface-muted">
            {summaryText}
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-3">
          <span
            className={`font-mono text-[12px] font-medium tabular-nums ${scoreColorClass}`}
          >
            {scoreDisplay}
          </span>
          <AccordionChevron open={expanded} />
        </div>
      </button>

      <div
        className={
          expanded
            ? 'flex flex-col gap-4 border-t border-outline-subtle bg-surface-subtle px-6 pb-6 pt-3'
            : 'hidden flex-col gap-4 border-t border-outline-subtle bg-surface-subtle px-6 pb-6 pt-3 print:flex'
        }
      >
        {hasRawEvidence && (
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center print:hidden">
            {meta?.description ? (
              <p className="text-[13px] text-on-surface-subtle">
                {meta.description}
              </p>
            ) : (
              <span />
            )}
            <div
              role="tablist"
              aria-label="Check detail view"
              className="inline-flex shrink-0 self-start rounded-full border border-outline-subtle bg-surface-muted p-0.5"
            >
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'summary'}
                onClick={() => setActiveTab('summary')}
                className={`cursor-pointer rounded-full px-3 py-1 text-[11px] font-semibold transition-colors ${
                  activeTab === 'summary'
                    ? 'bg-surface text-on-surface shadow-sm'
                    : 'text-on-surface-muted hover:text-on-surface'
                }`}
              >
                Summary
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'raw'}
                onClick={() => setActiveTab('raw')}
                className={`cursor-pointer rounded-full px-3 py-1 text-[11px] font-semibold transition-colors ${
                  activeTab === 'raw'
                    ? 'bg-surface text-on-surface shadow-sm'
                    : 'text-on-surface-muted hover:text-on-surface'
                }`}
              >
                Raw
              </button>
            </div>
          </div>
        )}

        {!hasRawEvidence && meta?.description && (
          <p className="text-[13px] text-on-surface-subtle">
            {meta.description}
          </p>
        )}

        {activeTab === 'raw' && hasRawEvidence ? (
          <pre className="max-h-72 overflow-x-auto rounded-xl bg-surface p-4 font-mono text-[12px] text-on-surface print:hidden">
            {JSON.stringify(check.evidenceSummary, null, 2)}
          </pre>
        ) : (
          <div className="flex flex-col gap-4">
            {isLookalikeInfo && (
              <p className="border-l-2 border-outline pl-3 text-[13px] text-on-surface-subtle">
                {LOOKALIKE_NEXT_STEP}
              </p>
            )}

            <CheckEvidenceList
              evidenceRows={evidenceRows}
              observedValue={check.observedValue}
            />

            {check.status !== 'PASS' && check.expectedCondition && (
              <div className="border-t border-outline-subtle pt-3">
                <h3 className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                  What good looks like
                </h3>
                <p className="mt-1 break-words text-[13px] text-on-surface-subtle">
                  {check.expectedCondition}
                </p>
              </div>
            )}

            {check.status !== 'PASS' && unconfirmedNotes.length > 0 && (
              <div className="border-t border-outline-subtle pt-3">
                <h3 className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                  What we couldn&apos;t confirm
                </h3>
                <ul className="mt-1.5 space-y-1 text-[13px] text-on-surface-subtle">
                  {unconfirmedNotes.map((note) => (
                    <li key={note} className="flex items-start gap-2">
                      <Info
                        className="mt-0.5 h-4 w-4 shrink-0 text-on-surface-muted"
                        aria-hidden="true"
                      />
                      <span className="break-words">{note}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

interface ReportFixItem {
  affectedCheck: string;
  title: string;
  severity: string;
  reason: string;
  suggestedAction: string;
  limitationsOrPrerequisites: string;
}

function TopFixesSection({
  recommendations,
  domain,
  checks,
  dnsHostGuide,
  showAllFixes,
  onToggleShowAll,
  expandedFixes,
  onToggleFix,
}: Readonly<{
  recommendations: ReportFixItem[];
  domain: string;
  checks: PublicScanCheck[];
  dnsHostGuide: { provider: string | null; steps: string };
  showAllFixes: boolean;
  onToggleShowAll: () => void;
  expandedFixes: Set<string>;
  onToggleFix: (key: string) => void;
}>) {
  if (recommendations.length === 0) return null;
  const visibleFixes = showAllFixes
    ? recommendations
    : recommendations.slice(0, 3);

  return (
    <section aria-labelledby="recommendations-heading" className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-2">
        <h2
          id="recommendations-heading"
          className="text-[18px] font-semibold leading-[26px] text-on-surface"
        >
          Top fixes ({recommendations.length})
        </h2>
        {recommendations.length > 3 && (
          <button
            type="button"
            onClick={onToggleShowAll}
            className="cursor-pointer text-[13px] font-semibold text-primary hover:text-primary-hover print:hidden"
          >
            {showAllFixes
              ? 'Show top 3'
              : `Show all (${recommendations.length})`}
          </button>
        )}
      </div>

      <div className="divide-y divide-outline-subtle overflow-hidden rounded-2xl border border-outline-subtle bg-surface">
        {visibleFixes.map((rec, index) => {
          const fixKey = `${rec.affectedCheck}-${rec.title}`;
          const isOpen = expandedFixes.has(fixKey);
          const dnsRecord = getSuggestedDnsRecord(
            rec.affectedCheck,
            domain,
            checks,
          );
          return (
            <div key={fixKey}>
              <button
                type="button"
                aria-expanded={isOpen}
                onClick={() => onToggleFix(fixKey)}
                className="flex w-full cursor-pointer items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-surface-subtle"
              >
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-3 sm:flex-nowrap">
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-surface-muted font-mono text-[12px] font-medium text-on-surface">
                    {index + 1}
                  </span>
                  <RecommendationSeverityBadge severity={rec.severity} />
                  <span className="shrink-0 font-mono text-[12px] text-on-surface-muted">
                    {rec.affectedCheck}
                  </span>
                  <span className="truncate text-[15px] font-semibold text-on-surface">
                    {rec.title}
                  </span>
                </div>
                <AccordionChevron open={isOpen} />
              </button>

              <div
                className={
                  isOpen
                    ? 'flex flex-col gap-5 bg-surface px-6 pb-6 pt-2'
                    : 'hidden flex-col gap-5 bg-surface px-6 pb-6 pt-2 print:flex'
                }
              >
                <p className="text-[15px] leading-[22px] text-on-surface-subtle">
                  {rec.reason}
                </p>

                <div className="flex items-start justify-between gap-4 rounded-xl bg-surface-subtle p-4">
                  <div className="flex min-w-0 flex-col gap-1">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                      Suggested Action
                    </span>
                    <p className="break-words text-[13px] text-on-surface">
                      {rec.suggestedAction}
                    </p>
                  </div>
                  <CopyTextButton
                    text={rec.suggestedAction}
                    label={`Copy suggested action for ${rec.title}`}
                    compact
                  />
                </div>

                {dnsRecord && (
                  <div className="flex flex-col gap-2.5">
                    <div className="flex items-center justify-between gap-4">
                      <div className="flex flex-col gap-0.5">
                        <span className="text-[13px] font-semibold text-on-surface">
                          DNS record to add
                          {dnsHostGuide.provider
                            ? ` (${dnsHostGuide.provider})`
                            : ''}
                        </span>
                        <span className="text-[13px] text-on-surface-muted">
                          {dnsHostGuide.steps}
                        </span>
                      </div>
                      <CopyTextButton
                        text={dnsRecord.value}
                        label={`Copy ${dnsRecord.recordType} record value`}
                      />
                    </div>

                    <div className="divide-y divide-outline-subtle overflow-hidden rounded-xl bg-surface-subtle">
                      <div className="grid grid-cols-12 items-center gap-4 px-4 py-2.5">
                        <span className="col-span-3 text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted sm:col-span-2">
                          Type
                        </span>
                        <code className="col-span-9 font-mono text-[12px] text-on-surface sm:col-span-10">
                          {dnsRecord.recordType}
                        </code>
                      </div>
                      <div className="grid grid-cols-12 items-center gap-4 px-4 py-2.5">
                        <span className="col-span-3 text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted sm:col-span-2">
                          Host
                        </span>
                        <code className="col-span-9 font-mono text-[12px] text-on-surface sm:col-span-10">
                          {dnsRecord.host}
                        </code>
                      </div>
                      <div className="grid grid-cols-12 items-center gap-4 px-4 py-2.5">
                        <span className="col-span-3 text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted sm:col-span-2">
                          Value
                        </span>
                        <code className="col-span-9 break-all font-mono text-[12px] text-on-surface sm:col-span-10">
                          {dnsRecord.value}
                        </code>
                      </div>
                    </div>
                  </div>
                )}

                <p className="text-[13px] text-on-surface-muted">
                  <strong className="text-on-surface-subtle">
                    Safety note:
                  </strong>{' '}
                  {rec.limitationsOrPrerequisites}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function ChecksGroupedSection({
  totalCount,
  failingChecks,
  warningChecks,
  passingChecks,
  extraProtectionChecks,
  allChecksExpanded,
  showPassedChecks,
  expandedChecks,
  onToggleAll,
  onTogglePassed,
  onToggleCheck,
}: Readonly<{
  totalCount: number;
  failingChecks: PublicScanCheck[];
  warningChecks: PublicScanCheck[];
  passingChecks: PublicScanCheck[];
  extraProtectionChecks: PublicScanCheck[];
  allChecksExpanded: boolean;
  showPassedChecks: boolean;
  expandedChecks: Set<string>;
  onToggleAll: () => void;
  onTogglePassed: () => void;
  onToggleCheck: (checkType: string) => void;
}>) {
  const hasAttentionChecks =
    failingChecks.length > 0 || warningChecks.length > 0;
  const showPassedList =
    !hasAttentionChecks || showPassedChecks || allChecksExpanded;

  return (
    <section aria-labelledby="checks-heading" className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-2">
        <h2
          id="checks-heading"
          className="text-[18px] font-semibold leading-[26px] text-on-surface"
        >
          Checks ({totalCount})
        </h2>
        {totalCount > 0 && (
          <button
            type="button"
            onClick={onToggleAll}
            className="cursor-pointer text-[13px] font-semibold text-primary hover:text-primary-hover print:hidden"
          >
            {allChecksExpanded ? 'Collapse all' : 'Expand all'}
          </button>
        )}
      </div>

      <div className="divide-y divide-outline-subtle overflow-hidden rounded-2xl border border-outline-subtle bg-surface">
        {totalCount === 0 ? (
          <div className="p-6 text-[14px] text-on-surface-muted">
            No check records were persisted for this scan.
          </div>
        ) : (
          <>
            {failingChecks.length > 0 && (
              <>
                <div className="bg-surface-subtle px-6 py-2.5">
                  <span className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                    Needs attention ({failingChecks.length})
                  </span>
                </div>
                {failingChecks.map((check) => (
                  <CheckRow
                    key={check.checkType}
                    check={check}
                    expanded={expandedChecks.has(check.checkType)}
                    onToggle={() => onToggleCheck(check.checkType)}
                  />
                ))}
              </>
            )}

            {warningChecks.length > 0 && (
              <>
                <div className="bg-surface-subtle px-6 py-2.5">
                  <span className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                    Warnings &amp; advisories ({warningChecks.length})
                  </span>
                </div>
                {warningChecks.map((check) => (
                  <CheckRow
                    key={check.checkType}
                    check={check}
                    expanded={expandedChecks.has(check.checkType)}
                    onToggle={() => onToggleCheck(check.checkType)}
                  />
                ))}
              </>
            )}

            {passingChecks.length > 0 && (
              <>
                {hasAttentionChecks ? (
                  <button
                    type="button"
                    aria-expanded={showPassedChecks}
                    onClick={onTogglePassed}
                    className="flex w-full cursor-pointer items-center justify-between bg-surface-subtle px-6 py-2.5 text-left transition-colors hover:bg-surface-muted print:hidden"
                  >
                    <span className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                      Passed ({passingChecks.length})
                    </span>
                    <AccordionChevron open={showPassedChecks} />
                  </button>
                ) : (
                  <div className="bg-surface-subtle px-6 py-2.5">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                      Passed ({passingChecks.length})
                    </span>
                  </div>
                )}
                <div
                  className={
                    showPassedList
                      ? 'divide-y divide-outline-subtle'
                      : 'hidden divide-y divide-outline-subtle print:block'
                  }
                >
                  {passingChecks.map((check) => (
                    <CheckRow
                      key={check.checkType}
                      check={check}
                      expanded={expandedChecks.has(check.checkType)}
                      onToggle={() => onToggleCheck(check.checkType)}
                    />
                  ))}
                </div>
              </>
            )}

            {extraProtectionChecks.length > 0 && (
              <>
                <div className="bg-surface-subtle px-6 py-2.5">
                  <span className="text-[11px] font-semibold uppercase tracking-[0.3px] text-on-surface-muted">
                    Extra protection ({extraProtectionChecks.length})
                  </span>
                </div>
                {extraProtectionChecks.map((check) => (
                  <CheckRow
                    key={check.checkType}
                    check={check}
                    expanded={expandedChecks.has(check.checkType)}
                    onToggle={() => onToggleCheck(check.checkType)}
                  />
                ))}
              </>
            )}
          </>
        )}
      </div>
    </section>
  );
}

function BottomContextCard({
  optionalExtraRecommendations,
  showOptionalFixes,
  onToggleOptionalFixes,
  showAdditionalContext,
  onToggleAdditionalContext,
  spoofExample,
  limitations,
  dkimUnassessed,
  showContextSection,
}: Readonly<{
  optionalExtraRecommendations: ReportFixItem[];
  showOptionalFixes: boolean;
  onToggleOptionalFixes: () => void;
  showAdditionalContext: boolean;
  onToggleAdditionalContext: () => void;
  spoofExample: ReturnType<typeof getSpoofRiskExample>;
  limitations: string[];
  dkimUnassessed: boolean;
  showContextSection: boolean;
}>) {
  const scanNotesCount =
    limitations.length + (dkimUnassessed && limitations.length === 0 ? 1 : 0);
  const showAdditionalRow =
    showContextSection && (Boolean(spoofExample) || scanNotesCount > 0);
  if (optionalExtraRecommendations.length === 0 && !showAdditionalRow) {
    return null;
  }

  return (
    <section
      aria-label="Optional improvements and additional context"
      className="divide-y divide-outline-subtle overflow-hidden rounded-2xl border border-outline-subtle bg-surface"
    >
      {optionalExtraRecommendations.length > 0 && (
        <div>
          <button
            type="button"
            aria-expanded={showOptionalFixes}
            onClick={onToggleOptionalFixes}
            className="flex w-full cursor-pointer items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-surface-subtle"
          >
            <span className="text-[15px] font-semibold text-on-surface">
              Optional improvements ({optionalExtraRecommendations.length})
            </span>
            <AccordionChevron open={showOptionalFixes} />
          </button>
          <div
            className={
              showOptionalFixes
                ? 'border-t border-outline-subtle bg-surface-subtle px-6 pb-5 pt-3'
                : 'hidden border-t border-outline-subtle bg-surface-subtle px-6 pb-5 pt-3 print:block'
            }
          >
            <ul className="space-y-3 text-[13px] text-on-surface-subtle">
              {optionalExtraRecommendations.map((rec) => (
                <li
                  key={`${rec.affectedCheck}-${rec.title}`}
                  className="flex flex-col gap-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-on-surface">
                      <span className="mr-2 font-mono text-[12px] text-primary">
                        {rec.affectedCheck}
                      </span>
                      {rec.title}
                    </span>
                    <CopyTextButton
                      text={rec.suggestedAction}
                      label={`Copy ${rec.title}`}
                      compact
                    />
                  </div>
                  <p>{rec.suggestedAction}</p>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {showAdditionalRow && (
        <div>
          <button
            type="button"
            aria-expanded={showAdditionalContext}
            onClick={onToggleAdditionalContext}
            className="flex w-full cursor-pointer items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-surface-subtle"
          >
            <span className="text-[15px] font-semibold text-on-surface">
              Additional context
            </span>
            <AccordionChevron open={showAdditionalContext} />
          </button>
          <div
            className={
              showAdditionalContext
                ? 'flex flex-col gap-4 border-t border-outline-subtle bg-surface-subtle px-6 pb-6 pt-4'
                : 'hidden flex-col gap-4 border-t border-outline-subtle bg-surface-subtle px-6 pb-6 pt-4 print:flex'
            }
          >
            {spoofExample && (
              <div className="flex flex-col gap-2 rounded-xl bg-warn-container p-4">
                <div className="flex items-center gap-2 text-on-warn-container">
                  <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="text-[13px] font-semibold">
                    What a scammer could send right now
                  </span>
                </div>
                <p className="text-[13px] text-on-warn-container/90">
                  {spoofExample.reason}
                </p>
                <div className="flex flex-col gap-1 rounded-lg bg-surface p-3 font-mono text-[12px] text-on-surface">
                  <span>From: {spoofExample.fromAddress}</span>
                  <span>Subject: {spoofExample.subject}</span>
                  <span className="mt-1 font-sans text-[13px] text-on-surface-subtle">
                    &ldquo;{spoofExample.body}&rdquo;
                  </span>
                </div>
              </div>
            )}

            {scanNotesCount > 0 && (
              <ul className="list-disc space-y-1 pl-5 text-[13px] text-on-surface-muted">
                {dkimUnassessed && limitations.length === 0 && (
                  <li>
                    {DKIM_UNASSESSED_MESSAGE} {DKIM_UNASSESSED_DETAIL}
                  </li>
                )}
                {limitations.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </section>
  );
}

function isDmarcRuaTip(rec: { affectedCheck: string; title: string }): boolean {
  return (
    rec.affectedCheck === 'DMARC' &&
    rec.title === 'Add a DMARC reporting address (optional)'
  );
}

function deriveReportState(report: PublicScanReportResponse) {
  const mainRecommendations = sortRecommendationsBySeverity(
    report.recommendations.filter(
      (rec) =>
        MAIN_FIX_CHECK_TYPES.has(rec.affectedCheck) && !isDmarcRuaTip(rec),
    ),
  );
  const optionalExtraRecommendations = sortRecommendationsBySeverity(
    report.recommendations.filter(
      (rec) =>
        EXTRA_PROTECTION_CHECK_TYPES.has(rec.affectedCheck) ||
        isDmarcRuaTip(rec),
    ),
  );
  const limitations = (report.summary?.limitations ?? []).map((item) =>
    item.toLowerCase().includes("don't know your selector")
      ? DKIM_UNASSESSED_MESSAGE
      : item,
  );
  const mainChecks = report.checks.filter(
    (check) => !EXTRA_PROTECTION_CHECK_TYPES.has(check.checkType),
  );
  const extraProtectionChecks = report.checks.filter((check) =>
    EXTRA_PROTECTION_CHECK_TYPES.has(check.checkType),
  );
  const mxCheck = report.checks.find((check) => check.checkType === 'MX');
  const isIntentionalNoEmailDomain =
    mxCheck?.evidenceSummary?.intentionalNoEmailDomain === true;
  const isNxdomain = report.checks.some(
    (check) => check.evidenceSummary?.nxdomain === true,
  );
  const dkimUnassessed = report.checks.some(
    (check) =>
      check.checkType === 'DKIM' &&
      (check.status === 'SKIPPED' || check.status === 'NOT_ASSESSED'),
  );

  return {
    mainRecommendations,
    optionalExtraRecommendations,
    limitations,
    scannedAt: report.completedAt ?? report.requestedAt,
    mainChecks,
    extraProtectionChecks,
    isIntentionalNoEmailDomain,
    isNxdomain,
    deliveryFallback: isIntentionalNoEmailDomain
      ? 'Not applicable'
      : 'Unavailable',
    failedMessage: isNxdomain
      ? "This domain doesn't exist"
      : "We couldn't reach DNS, please try again",
    dkimUnassessed,
  };
}

export function ScanReportBody({
  report,
  actions,
}: Readonly<{
  report: PublicScanReportResponse;
  actions?: ReactNode;
}>) {
  const {
    mainRecommendations,
    optionalExtraRecommendations,
    limitations,
    scannedAt,
    mainChecks,
    extraProtectionChecks,
    isIntentionalNoEmailDomain,
    isNxdomain,
    deliveryFallback,
    failedMessage,
    dkimUnassessed,
  } = deriveReportState(report);

  const firstFixKey = mainRecommendations[0]
    ? `${mainRecommendations[0].affectedCheck}-${mainRecommendations[0].title}`
    : null;

  const [copiedFixes, setCopiedFixes] = useState(false);
  const [copyFixesError, setCopyFixesError] = useState<string | null>(null);
  const [showAllFixes, setShowAllFixes] = useState(false);
  const [showPassedChecks, setShowPassedChecks] = useState(false);
  const [showAdditionalContext, setShowAdditionalContext] = useState(false);
  const [showOptionalFixes, setShowOptionalFixes] = useState(false);
  const [expandedChecks, setExpandedChecks] = useState<Set<string>>(new Set());
  const [expandedFixes, setExpandedFixes] = useState<Set<string>>(() =>
    firstFixKey ? new Set([firstFixKey]) : new Set(),
  );

  const plainSummary =
    report.status !== 'FAILED'
      ? buildPlainEnglishSummary({
          domain: report.domain,
          isIntentionalNoEmailDomain,
          dkimUnassessed,
          mainRecommendations,
        })
      : null;
  const spoofExample =
    report.status !== 'FAILED'
      ? getSpoofRiskExample(
          report.domain,
          report.checks,
          isIntentionalNoEmailDomain,
        )
      : null;
  const dnsHostGuide = getDnsHostInstructions(
    report.summary?.domainBasics?.nameservers ?? [],
  );

  const allCheckTypes = report.checks.map((c) => c.checkType);
  const allChecksExpanded =
    allCheckTypes.length > 0 &&
    allCheckTypes.every((type) => expandedChecks.has(type));

  const toggleCheck = (checkType: string) => {
    setExpandedChecks((prev) => {
      const next = new Set(prev);
      if (next.has(checkType)) next.delete(checkType);
      else next.add(checkType);
      return next;
    });
  };

  const toggleAllChecks = () => {
    setExpandedChecks(allChecksExpanded ? new Set() : new Set(allCheckTypes));
  };

  const toggleFix = (key: string) => {
    setExpandedFixes((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const failingChecks = mainChecks.filter(
    (c) => c.status === 'FAIL' || c.status === 'ERROR',
  );
  const warningChecks = mainChecks.filter(
    (c) =>
      c.status !== 'FAIL' && c.status !== 'ERROR' && c.status !== 'PASS',
  );
  const passingChecks = mainChecks.filter((c) => c.status === 'PASS');

  return (
    <div className="flex flex-col gap-10">
      {/* 1. Top Meta Strip */}
      <section
        aria-label="Report metadata"
        className="flex flex-col justify-between gap-4 md:flex-row md:items-center"
      >
        <div className="flex min-w-0 flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="min-w-0 break-all font-mono text-[24px] font-semibold leading-[32px] tracking-[-0.15px] text-on-surface">
              {report.domain}
            </h1>
            <StatusBadge status={report.status} />
          </div>
          <p className="text-[13px] tabular-nums text-on-surface-muted">
            Scanned {new Date(scannedAt).toLocaleString('en-GB')}
            {report.rulesVersion ? ` • Rules ${report.rulesVersion}` : ''}
            {report.expiresAt
              ? ` • Expires ${new Date(report.expiresAt).toLocaleDateString('en-GB')}`
              : ''}
          </p>
        </div>

        <div className="flex flex-col items-start gap-1 md:items-end print:hidden">
          <div className="flex flex-wrap items-center gap-2.5">
            {report.recommendations.length > 0 && (
              <Button
                variant="secondary"
                size="sm"
                onClick={async () => {
                  setCopyFixesError(null);
                  const text = report.recommendations
                    .map(
                      (r, i) =>
                        `${i + 1}. [${r.severity}] ${r.title} (${r.affectedCheck})\n   Why: ${r.reason}\n   Fix: ${r.suggestedAction}`,
                    )
                    .join('\n\n');
                  const ok = await copyTextSafely(
                    `Email Health Fixes for ${report.domain}\n\n${text}`,
                  );
                  if (ok) {
                    setCopiedFixes(true);
                    setTimeout(() => setCopiedFixes(false), 2000);
                  } else {
                    setCopyFixesError(
                      'Copy failed. Please use Print / PDF or copy individually.',
                    );
                  }
                }}
              >
                {copiedFixes ? (
                  <Check className="h-4 w-4 text-pass" aria-hidden="true" />
                ) : (
                  <Copy className="h-4 w-4" aria-hidden="true" />
                )}
                <span>{copiedFixes ? 'Copied' : 'Copy Fixes'}</span>
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => window.print()}
            >
              <Printer className="h-4 w-4" aria-hidden="true" />
              <span>Print / PDF</span>
            </Button>
            {actions}
          </div>
          {copyFixesError && (
            <span role="alert" className="text-[12px] text-error">
              {copyFixesError}
            </span>
          )}
        </div>
      </section>

      {/* 2. Hero Score & Plain-English Verdict Card */}
      {report.status !== 'FAILED' ? (
        <section
          aria-label="Overall score and verdict"
          className="flex flex-col gap-6 rounded-2xl border border-outline-subtle bg-surface p-6 shadow-sm md:flex-row md:items-center md:gap-8 md:p-7"
        >
          <div className="flex shrink-0 items-center gap-5">
            <div
              className={`flex h-16 w-16 shrink-0 items-center justify-center rounded-xl ${gradeBadgeClasses(
                report.scores.grade,
              )}`}
            >
              <span className="text-[32px] font-bold leading-none">
                {report.scores.grade ?? '—'}
              </span>
            </div>
            <div className="flex flex-col gap-1">
              <div className="flex items-baseline gap-1 tabular-nums">
                <span className="text-[32px] font-bold leading-none text-on-surface">
                  {report.scores.total ?? '—'}
                </span>
                <span className="text-[15px] text-on-surface-muted">/100</span>
              </div>
              <p className="whitespace-nowrap text-[13px] tabular-nums text-on-surface-muted">
                Delivery{' '}
                {report.scores.delivery !== null
                  ? `${report.scores.delivery}/100`
                  : deliveryFallback}{' '}
                • Security{' '}
                {report.scores.security !== null
                  ? `${report.scores.security}/100`
                  : 'Unavailable'}
              </p>
            </div>
          </div>

          <div
            className="hidden h-14 w-px shrink-0 bg-outline-subtle md:block"
            aria-hidden="true"
          />

          {plainSummary && (
            <div className="flex flex-col gap-1.5">
              <h2 className="text-[18px] font-semibold leading-[26px] text-on-surface">
                {plainSummary.headline}
              </h2>
              <p className="text-[15px] leading-[22px] text-on-surface-subtle">
                {plainSummary.detail}
              </p>
            </div>
          )}
        </section>
      ) : (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-2xl border border-error/30 bg-error-container p-5 text-on-error-container"
        >
          <AlertCircle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <div>
            <h2 className="text-[18px] font-semibold">{failedMessage}</h2>
            <p className="mt-1 text-[14px]">
              {isNxdomain
                ? 'No public DNS records exist for this domain, so scoring was skipped.'
                : 'DNS lookups failed or timed out across checks. Please retry in a moment.'}
            </p>
          </div>
        </div>
      )}

      {/* 3. Top Fixes */}
      <TopFixesSection
        recommendations={mainRecommendations}
        domain={report.domain}
        checks={report.checks}
        dnsHostGuide={dnsHostGuide}
        showAllFixes={showAllFixes}
        onToggleShowAll={() => setShowAllFixes((prev) => !prev)}
        expandedFixes={expandedFixes}
        onToggleFix={toggleFix}
      />

      {/* 4. Checks Grouped by Outcome */}
      <ChecksGroupedSection
        totalCount={report.checks.length}
        failingChecks={failingChecks}
        warningChecks={warningChecks}
        passingChecks={passingChecks}
        extraProtectionChecks={extraProtectionChecks}
        allChecksExpanded={allChecksExpanded}
        showPassedChecks={showPassedChecks}
        expandedChecks={expandedChecks}
        onToggleAll={toggleAllChecks}
        onTogglePassed={() => setShowPassedChecks((prev) => !prev)}
        onToggleCheck={toggleCheck}
      />

      {/* 5. Domain Basics */}
      {report.status !== 'FAILED' && report.summary?.domainBasics && (
        <DomainBasicsSection basics={report.summary.domainBasics} />
      )}

      {/* 6. Bottom Collapsible Context Card */}
      <BottomContextCard
        optionalExtraRecommendations={optionalExtraRecommendations}
        showOptionalFixes={showOptionalFixes}
        onToggleOptionalFixes={() => setShowOptionalFixes((prev) => !prev)}
        showAdditionalContext={showAdditionalContext}
        onToggleAdditionalContext={() =>
          setShowAdditionalContext((prev) => !prev)
        }
        spoofExample={spoofExample}
        limitations={limitations}
        dkimUnassessed={dkimUnassessed}
        showContextSection={report.status !== 'FAILED'}
      />
    </div>
  );
}
