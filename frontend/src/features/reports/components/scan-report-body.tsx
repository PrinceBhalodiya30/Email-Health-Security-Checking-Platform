'use client';

import {
  AlertCircle,
  ChevronDown,
  ChevronUp,
  Info,
  ShieldAlert,
} from 'lucide-react';
import { ReactNode, useState } from 'react';
import { StatusBadge } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { CHECK_METADATA_BY_TYPE } from '@/lib/constants/checks';
import { PublicScanCheck, PublicScanReportResponse } from '@/types/public-scan';

const EXTRA_PROTECTION_CHECK_TYPES = new Set([
  'CAA',
  'DNSSEC',
  'MTA_STS',
  'TLS_RPT',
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

function CheckRow({ check }: Readonly<{ check: PublicScanCheck }>) {
  const [expanded, setExpanded] = useState(
    check.status === 'FAIL' || check.status === 'WARN',
  );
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
          <span className="truncate text-[14px] text-on-surface-subtle">
            {check.summary ?? 'No summary available.'}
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
                <p className="mb-1.5 text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
                  Observed DNS Evidence
                </p>
                <pre className="max-h-72 overflow-x-auto rounded-lg border border-outline-subtle bg-surface p-3 font-mono text-[12px] text-on-surface">
                  {JSON.stringify(check.evidenceSummary, null, 2)}
                </pre>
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
  const isNoOrNullMx =
    mxCheck !== undefined &&
    (mxCheck.status === 'FAIL' || mxCheck.evidenceSummary?.nullMx === true);

  return (
    <div className="space-y-8">
      {/* Top Header Bar */}
      <Card variant="elevated">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="font-mono text-[26px] font-bold text-on-surface">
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
              : isNoOrNullMx
                ? 'Not applicable'
                : 'Unavailable'}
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
      {(report.status === 'PARTIAL' || limitations.length > 0) && (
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

        {report.recommendations.length > 0 ? (
          <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
            {report.recommendations.map((rec) => (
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
                  <StatusBadge
                    status={
                      rec.severity === 'CRITICAL' || rec.severity === 'HIGH'
                        ? 'FAIL'
                        : 'WARN'
                    }
                  />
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
              No remediation recommendations were triggered from assessed
              warnings or failures.
            </p>
          </Card>
        )}
      </section>
    </div>
  );
}
