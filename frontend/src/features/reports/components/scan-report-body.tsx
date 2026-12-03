'use client';

import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe,
  Info,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { ReactNode, useState } from 'react';
import { StatusBadge } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { CHECK_METADATA_BY_TYPE } from '@/lib/constants/checks';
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

function gradeColor(grade: string | null): string {
  switch (grade) {
    case 'A':
      return 'bg-pass-container text-on-pass-container border-pass/30';
    case 'B':
    case 'C':
      return 'bg-warn-container text-on-warn-container border-warn/30';
    case 'D':
    case 'E':
    case 'F':
      return 'bg-error-container text-on-error-container border-error/30';
    default:
      return 'bg-unassessed-container text-on-unassessed-container border-outline';
  }
}

function formatCheckScore(
  score: number | null,
  maxScore: number | null,
): string {
  if (score !== null && maxScore !== null) {
    return `${score}/${maxScore}`;
  }
  if (maxScore !== null) {
    return `—/${maxScore}`;
  }
  return '—';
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
}: Readonly<{
  severity: string;
  subtle?: boolean;
}>) {
  const normalized = severity.toUpperCase();
  const label = severityLabel(normalized);

  if (subtle) {
    return (
      <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full bg-surface-muted px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-[0.3px] whitespace-nowrap text-on-surface-muted">
        <span className="h-1.5 w-1.5 rounded-full bg-on-surface-muted" aria-hidden="true" />
        <span>{label}</span>
      </span>
    );
  }

  let container = 'bg-surface-muted text-on-surface-muted';
  let dot = 'bg-on-surface-muted';
  if (normalized === 'CRITICAL' || normalized === 'HIGH') {
    container = 'bg-error-container text-on-error-container';
    dot = 'bg-error';
  } else if (normalized === 'MEDIUM') {
    container = 'bg-warn-container text-on-warn-container';
    dot = 'bg-warn';
  }

  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-[0.3px] whitespace-nowrap ${container}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} aria-hidden="true" />
      <span>{label}</span>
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
    description = 'The domain points to a server over both IPv4 and IPv6.';
  } else if (ipv4.length > 0) {
    description = 'The domain points to a server over IPv4.';
  } else if (ipv6.length > 0) {
    description = 'The domain points to a server over IPv6.';
  }

  return { badge, description };
}

function formatNameserverSummary(nameservers: string[]) {
  const count = nameservers.length;
  const badge = `${count} ${count === 1 ? 'nameserver' : 'nameservers'}`;

  let description = 'No nameserver records were returned for this domain.';
  if (count >= 2) {
    description = `Your domain is served by ${count} nameservers, so one failing won't take it offline.`;
  } else if (count === 1) {
    description =
      'Only 1 nameserver found — if it goes offline, your website and email will stop resolving.';
  }

  return { badge, description, isSinglePointOfFailure: count === 1, isHealthy: count >= 2 };
}

function DomainBasicsSection({
  basics,
}: Readonly<{ basics: DomainBasicsSummary }>) {
  const [showWebDetails, setShowWebDetails] = useState(false);
  const [showNsDetails, setShowNsDetails] = useState(false);

  const web = formatWebAddressSummary(basics.ipv4, basics.ipv6);
  const ns = formatNameserverSummary(basics.nameservers);
  const hasWebRecords = basics.ipv4.length > 0 || basics.ipv6.length > 0;
  const hasNsRecords = basics.nameservers.length > 0;

  return (
    <section aria-labelledby="domain-basics-heading">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id="domain-basics-heading" className="text-[18px] font-semibold">
          Domain Basics
        </h2>
        <span className="text-[12px] text-on-surface-muted">
          Informational only — not included in your email score
        </span>
      </div>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card className="p-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Globe
                className="h-4 w-4 shrink-0 text-primary"
                aria-hidden="true"
              />
              <span className="text-[14px] font-semibold text-on-surface">
                Web address
              </span>
            </div>
            <span className="rounded-full bg-surface-muted px-2.5 py-0.5 font-mono text-[12px] font-medium text-on-surface-subtle">
              {web.badge}
            </span>
          </div>
          <p className="mt-2 text-[13px] text-on-surface-subtle">
            {web.description}
          </p>
          {hasWebRecords && (
            <div className="mt-3">
              <button
                type="button"
                aria-expanded={showWebDetails}
                onClick={() => setShowWebDetails((prev) => !prev)}
                className="inline-flex items-center gap-1 text-[12px] font-medium text-primary hover:underline"
              >
                <span>
                  {showWebDetails
                    ? 'Hide technical details'
                    : 'Technical details'}
                </span>
                {showWebDetails ? (
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
              {showWebDetails && (
                <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-outline bg-surface p-3 font-mono text-[12px] text-on-surface-subtle">
                  {JSON.stringify(
                    { ipv4: basics.ipv4, ipv6: basics.ipv6 },
                    null,
                    2,
                  )}
                </pre>
              )}
            </div>
          )}
        </Card>

        <Card className="p-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Server
                className="h-4 w-4 shrink-0 text-primary"
                aria-hidden="true"
              />
              <span className="text-[14px] font-semibold text-on-surface">
                Nameservers
              </span>
            </div>
            <span
              className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-mono text-[12px] font-medium ${
                ns.isSinglePointOfFailure
                  ? 'bg-warn-container text-on-warn-container'
                  : 'bg-surface-muted text-on-surface-subtle'
              }`}
            >
              {ns.isHealthy && (
                <CheckCircle2
                  className="h-3.5 w-3.5 text-pass"
                  aria-hidden="true"
                />
              )}
              {ns.isSinglePointOfFailure && (
                <AlertTriangle
                  className="h-3.5 w-3.5 text-warn"
                  aria-hidden="true"
                />
              )}
              <span>{ns.badge}</span>
            </span>
          </div>
          <p className="mt-2 text-[13px] text-on-surface-subtle">
            {ns.description}
          </p>
          {hasNsRecords && (
            <div className="mt-3">
              <button
                type="button"
                aria-expanded={showNsDetails}
                onClick={() => setShowNsDetails((prev) => !prev)}
                className="inline-flex items-center gap-1 text-[12px] font-medium text-primary hover:underline"
              >
                <span>
                  {showNsDetails
                    ? 'Hide technical details'
                    : 'Technical details'}
                </span>
                {showNsDetails ? (
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                ) : (
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
              {showNsDetails && (
                <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-outline bg-surface p-3 font-mono text-[12px] text-on-surface-subtle">
                  {JSON.stringify({ nameservers: basics.nameservers }, null, 2)}
                </pre>
              )}
            </div>
          )}
        </Card>
      </div>
    </section>
  );
}

function CheckRow({ check }: Readonly<{ check: PublicScanCheck }>) {
  const [expanded, setExpanded] = useState(false);
  const [showTechnical, setShowTechnical] = useState(false);
  const scoreDisplay = formatCheckScore(check.score, check.maxScore);
  const meta = CHECK_METADATA_BY_TYPE[check.checkType];

  return (
    <div className="border-b border-outline-subtle last:border-b-0">
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="flex w-full cursor-pointer items-center justify-between gap-4 px-5 py-4 text-left transition-colors hover:bg-surface-subtle"
        aria-expanded={expanded}
      >
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-3">
          <span className="font-mono text-[13px] font-semibold text-on-surface">
            {check.checkType}
          </span>
          <span className="rounded bg-surface-muted px-2 py-0.5 text-[11px] font-medium uppercase text-on-surface-muted">
            {check.category}
          </span>
          <StatusBadge status={check.status} />
          <span className="break-words text-[14px] text-on-surface-subtle">
            {check.checkType === 'DKIM' &&
            (check.status === 'SKIPPED' || check.status === 'NOT_ASSESSED')
              ? "DKIM couldn't be checked: we don't know your selector"
              : (check.summary ?? 'No summary available.')}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-4">
          <span className="font-mono text-[13px] font-medium text-on-surface-muted">
            {scoreDisplay}
          </span>
          {expanded ? (
            <ChevronUp
              className="h-4 w-4 text-on-surface-muted"
              aria-hidden="true"
            />
          ) : (
            <ChevronDown
              className="h-4 w-4 text-on-surface-muted"
              aria-hidden="true"
            />
          )}
        </div>
      </button>

      {expanded && (
        <div className="space-y-3 border-t border-outline-subtle bg-surface-subtle/60 px-5 py-4">
          {meta && (
            <p className="text-[13px] text-on-surface-subtle">
              <strong className="text-on-surface">{meta.label}:</strong>{' '}
              {meta.description}
            </p>
          )}

          {check.evidenceSummary &&
            Object.keys(check.evidenceSummary).length > 0 && (
              <div>
                <button
                  type="button"
                  onClick={() => setShowTechnical((prev) => !prev)}
                  aria-expanded={showTechnical}
                  className="inline-flex min-h-[44px] cursor-pointer items-center gap-2 rounded-lg border border-outline-subtle bg-surface px-3 py-2 text-[12px] font-semibold text-on-surface transition-colors hover:bg-surface-muted"
                >
                  <span>
                    {showTechnical
                      ? 'Hide technical details'
                      : 'Technical details'}
                  </span>
                  {showTechnical ? (
                    <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </button>
                {showTechnical && (
                  <pre className="mt-2 max-h-72 overflow-x-auto rounded-lg border border-outline-subtle bg-surface p-3 font-mono text-[12px] text-on-surface">
                    {JSON.stringify(check.evidenceSummary, null, 2)}
                  </pre>
                )}
              </div>
            )}

          {check.errorReason && (
            <div className="flex items-start gap-2 rounded-lg border border-outline bg-surface p-3 text-[13px] text-on-surface-subtle">
              <Info
                className="mt-0.5 h-4 w-4 shrink-0 text-on-surface-muted"
                aria-hidden="true"
              />
              <span>{check.errorReason}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function ScanReportBody({
  report,
  actions,
}: Readonly<{
  report: PublicScanReportResponse;
  actions?: ReactNode;
}>) {
  const limitations = report.summary?.limitations ?? [];
  const scannedAt = report.completedAt ?? report.requestedAt;
  const mainChecks = report.checks.filter(
    (check) => !EXTRA_PROTECTION_CHECK_TYPES.has(check.checkType),
  );
  const extraProtectionChecks = report.checks.filter((check) =>
    EXTRA_PROTECTION_CHECK_TYPES.has(check.checkType),
  );
  const mxCheck = report.checks.find((check) => check.checkType === 'MX');
  const isIntentionalNoEmailDomain =
    mxCheck?.evidenceSummary?.intentionalNoEmailDomain === true;
  const deliveryFallback = isIntentionalNoEmailDomain
    ? 'Not applicable'
    : 'Unavailable';
  const isNxdomain = report.checks.some(
    (check) => check.evidenceSummary?.nxdomain === true,
  );
  const failedMessage = isNxdomain
    ? "This domain doesn't exist"
    : "We couldn't reach DNS, please try again";
  const dkimUnassessed = report.checks.some(
    (check) =>
      check.checkType === 'DKIM' &&
      (check.status === 'SKIPPED' || check.status === 'NOT_ASSESSED'),
  );
  const mainRecommendations = report.recommendations.filter((rec) =>
    MAIN_FIX_CHECK_TYPES.has(rec.affectedCheck),
  );
  const optionalExtraRecommendations = report.recommendations.filter((rec) =>
    EXTRA_PROTECTION_CHECK_TYPES.has(rec.affectedCheck),
  );

  return (
    <div className="space-y-8">
      {/* Top Header Bar */}
      <Card variant="elevated">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="min-w-0 break-all font-mono text-[26px] font-bold text-on-surface">
                {report.domain}
              </h1>
              <StatusBadge status={report.status} />
            </div>
            <p className="mt-1.5 text-[13px] text-on-surface-muted">
              Scanned {new Date(scannedAt).toLocaleString()}
              {report.rulesVersion ? ` • Rules ${report.rulesVersion}` : ''}
              {report.expiresAt
                ? ` • Expires ${new Date(report.expiresAt).toLocaleDateString()}`
                : ''}
            </p>
          </div>

          {actions && (
            <div className="flex flex-wrap items-center gap-3">{actions}</div>
          )}
        </div>
      </Card>

      {/* Failed Scan Banner */}
      {report.status === 'FAILED' && (
        <section
          aria-label="Scan failed notice"
          className="rounded-xl border border-error/30 bg-error-container p-5 text-on-error-container"
        >
          <div className="flex items-start gap-3">
            <AlertCircle
              className="mt-0.5 h-5 w-5 shrink-0"
              aria-hidden="true"
            />
            <div>
              <h2 className="text-[16px] font-semibold">{failedMessage}</h2>
              <p className="mt-1 text-[13px]">
                {isNxdomain
                  ? 'No public DNS records exist for this domain, so scoring was skipped.'
                  : 'DNS lookups failed or timed out across checks. Please retry in a moment.'}
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Score Overview Cards */}
      <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
        <Card>
          <p className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Overall Grade &amp; Score
          </p>
          <div className="mt-3 flex items-center gap-4">
            <span
              className={`flex h-14 w-14 items-center justify-center rounded-xl border text-[28px] font-bold ${gradeColor(
                report.scores.grade,
              )}`}
            >
              {report.scores.grade ?? '—'}
            </span>
            <div>
              <p className="text-[28px] font-bold text-on-surface">
                {report.scores.total !== null
                  ? `${report.scores.total}/100`
                  : 'Unavailable'}
              </p>
              <p className="text-[12px] text-on-surface-muted">
                {report.scores.scoreExplanation ??
                  'Weighted from assessed checks'}
              </p>
            </div>
          </div>
        </Card>

        <Card>
          <p className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Deliverability Score
          </p>
          <p className="mt-3 text-[32px] font-bold text-on-surface">
            {report.scores.delivery !== null
              ? `${report.scores.delivery}/100`
              : deliveryFallback}
          </p>
          <p className="mt-1 text-[13px] text-on-surface-subtle">
            MX, SPF, DKIM, DMARC, Blocklists &amp; transport
          </p>
        </Card>

        <Card>
          <p className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Security Score
          </p>
          <p className="mt-3 text-[32px] font-bold text-on-surface">
            {report.scores.security !== null
              ? `${report.scores.security}/100`
              : 'Unavailable'}
          </p>
          <p className="mt-1 text-[13px] text-on-surface-subtle">
            SPF, DKIM, DMARC, Domain Risk &amp; extra protection
          </p>
        </Card>
      </div>

      {/* Completeness / Limitations Banner */}
      {(report.status === 'PARTIAL' ||
        limitations.length > 0 ||
        dkimUnassessed) &&
        report.status !== 'FAILED' && (
        <section
          aria-label="Scan completeness and limitations"
          className="rounded-xl border border-warn/30 bg-warn-container p-5 text-on-warn-container"
        >
          <div className="flex items-start gap-3">
            <AlertCircle
              className="mt-0.5 h-5 w-5 shrink-0"
              aria-hidden="true"
            />
            <div>
              <h2 className="text-[16px] font-semibold">
                {report.status === 'PARTIAL'
                  ? "Some checks couldn't be completed — Unassessed Checks Are Excluded From Penalties"
                  : 'Optional Checks Not Assessed — Excluded From Penalties'}
              </h2>
              <p className="mt-1 text-[13px]">
                Checks marked NOT ASSESSED or ERROR were not penalized in your
                score.
              </p>
              {dkimUnassessed && (
                <p className="mt-1.5 text-[13px] font-medium">
                  DKIM couldn&apos;t be checked: we don&apos;t know your
                  selector
                </p>
              )}
              {limitations.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-5 text-[13px]">
                  {limitations.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Domain Basics (Informational, Non-Scored) */}
      {report.status !== 'FAILED' && report.summary?.domainBasics && (
        <DomainBasicsSection basics={report.summary.domainBasics} />
      )}

      {/* Main Diagnostic Checks */}
      <section aria-labelledby="checks-heading">
        <div className="mb-3 flex items-center justify-between">
          <h2 id="checks-heading" className="text-[22px] font-semibold">
            Core Email &amp; Domain Checks
          </h2>
          <span className="text-[13px] text-on-surface-muted">
            Click any row to inspect observed DNS evidence
          </span>
        </div>
        <Card className="overflow-hidden p-0">
          {mainChecks.length > 0 ? (
            mainChecks.map((check) => (
              <CheckRow key={check.checkType} check={check} />
            ))
          ) : (
            <div className="p-6 text-[14px] text-on-surface-muted">
              No check records were persisted for this scan.
            </div>
          )}
        </Card>
      </section>

      {/* Extra protection */}
      {extraProtectionChecks.length > 0 && (
        <section aria-labelledby="extra-protection-heading">
          <div className="mb-3 flex items-center justify-between">
            <h2
              id="extra-protection-heading"
              className="text-[22px] font-semibold"
            >
              Extra protection
            </h2>
            <span className="text-[13px] text-on-surface-muted">
              Optional advanced security and transport checks
            </span>
          </div>
          <Card className="overflow-hidden p-0">
            {extraProtectionChecks.map((check) => (
              <CheckRow key={check.checkType} check={check} />
            ))}
          </Card>
        </section>
      )}

      {/* Prioritized Safe Recommendations */}
      <section aria-labelledby="recommendations-heading">
        <div className="mb-3 flex items-center justify-between">
          <h2
            id="recommendations-heading"
            className="text-[22px] font-semibold"
          >
            Prioritized Safe Recommendations
          </h2>
          <span className="text-[13px] text-on-surface-muted">
            Read-only guidance — DNS is never modified automatically
          </span>
        </div>

        {mainRecommendations.length > 0 ? (
          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            {mainRecommendations.map((rec) => (
              <Card key={`${rec.affectedCheck}-${rec.title}`}>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <span className="font-mono text-[12px] font-semibold text-primary">
                      {rec.affectedCheck}
                    </span>
                    <h3 className="mt-0.5 text-[17px] font-semibold text-on-surface">
                      {rec.title}
                    </h3>
                  </div>
                  <RecommendationSeverityBadge severity={rec.severity} />
                </div>

                <p className="mt-3 text-[14px] text-on-surface-subtle">
                  {rec.reason}
                </p>

                <div className="mt-3 rounded-lg bg-surface-subtle p-3 text-[13px] text-on-surface">
                  <p className="font-semibold">Suggested Action</p>
                  <p className="mt-1 text-on-surface-subtle">
                    {rec.suggestedAction}
                  </p>
                </div>

                <div className="mt-3 flex items-start gap-2 rounded-lg border border-warn/25 bg-warn-container/60 p-3 text-[12px] text-on-warn-container">
                  <ShieldAlert
                    className="mt-0.5 h-4 w-4 shrink-0"
                    aria-hidden="true"
                  />
                  <span>
                    <strong>Prerequisite / Safety:</strong>{' '}
                    {rec.limitationsOrPrerequisites}
                  </span>
                </div>
              </Card>
            ))}
          </div>
        ) : (
          <Card>
            <p className="text-[14px] text-on-surface-subtle">
              No core email or domain fixes were triggered from assessed warnings
              or failures.
            </p>
          </Card>
        )}
      </section>

      {/* Optional extras */}
      {optionalExtraRecommendations.length > 0 && (
        <section aria-labelledby="optional-extras-heading">
          <div className="mb-3 flex items-center justify-between">
            <h2
              id="optional-extras-heading"
              className="text-[22px] font-semibold"
            >
              Optional extras
            </h2>
            <span className="text-[13px] text-on-surface-muted">
              Advanced hardening suggestions (MTA-STS, TLS-RPT, CAA, DNSSEC)
            </span>
          </div>
          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            {optionalExtraRecommendations.map((rec) => (
              <Card key={`${rec.affectedCheck}-${rec.title}`}>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <span className="font-mono text-[12px] font-semibold text-primary">
                      {rec.affectedCheck}
                    </span>
                    <h3 className="mt-0.5 text-[17px] font-semibold text-on-surface">
                      {rec.title}
                    </h3>
                  </div>
                  <RecommendationSeverityBadge severity={rec.severity} subtle />
                </div>
                <p className="mt-3 text-[14px] text-on-surface-subtle">
                  {rec.reason}
                </p>
                <div className="mt-3 rounded-lg bg-surface-subtle p-3 text-[13px] text-on-surface">
                  <p className="font-semibold">Suggested Action</p>
                  <p className="mt-1 text-on-surface-subtle">
                    {rec.suggestedAction}
                  </p>
                </div>
              </Card>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
