'use client';

import {
  AlertCircle,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Info,
  Loader2,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldOff,
} from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import {
  usePublicScanReportQuery,
  useRevokePublicScanMutation,
} from '@/features/scanner/hooks/use-public-scan';
import { ApiError } from '@/lib/api/client';
import { getScanToken } from '@/lib/auth/scan-token-store';
import { PublicScanCheck } from '@/types/public-scan';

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

  return (
    <div className="border-b border-outline-subtle last:border-b-0">
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left transition-colors hover:bg-surface-subtle cursor-pointer"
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

        <div className="flex items-center gap-4 shrink-0">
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
        <div className="space-y-3 bg-surface-subtle px-5 py-4 text-[13px]">
          {check.observedValue && (
            <div>
              <p className="font-semibold text-on-surface-muted">
                Observed DNS / Policy Value
              </p>
              <pre className="mt-1 overflow-x-auto rounded-lg border border-outline-subtle bg-surface p-3 font-mono text-[12px] text-on-surface">
                {check.observedValue}
              </pre>
            </div>
          )}

          {check.expectedCondition && (
            <div>
              <p className="font-semibold text-on-surface-muted">
                Expected Condition
              </p>
              <p className="mt-0.5 text-on-surface-subtle">
                {check.expectedCondition}
              </p>
            </div>
          )}

          {check.errorReason && (
            <div className="flex items-start gap-2 rounded-lg border border-outline-subtle bg-surface p-3 text-on-surface-subtle">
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

function ReportNoticeCard({
  icon,
  title,
  message,
}: Readonly<{
  icon: React.ReactNode;
  title: string;
  message: string;
}>) {
  return (
    <div className="mx-auto max-w-2xl px-4 py-16">
      <Card variant="elevated" className="text-center">
        {icon}
        <h1 className="mt-4 text-[24px] font-semibold">{title}</h1>
        <p className="mt-2 text-[15px] text-on-surface-subtle">{message}</p>
        <div className="mt-6 flex justify-center">
          <Link href="/">
            <Button>Run a New Scan</Button>
          </Link>
        </div>
      </Card>
    </div>
  );
}

export function PublicScanReportView({
  scanId,
}: Readonly<{ scanId: string }>) {
  const router = useRouter();
  const [token, setToken] = useState<string | null | undefined>(undefined);

  useEffect(() => {
    setToken(getScanToken(scanId));
  }, [scanId]);

  const reportQuery = usePublicScanReportQuery(scanId, token ?? null);
  const revokeMutation = useRevokePublicScanMutation(scanId, token ?? null);

  useEffect(() => {
    if (
      reportQuery.error instanceof ApiError &&
      reportQuery.error.statusCode === 409
    ) {
      router.replace(`/scans/${scanId}`);
    }
  }, [reportQuery.error, router, scanId]);

  if (token === undefined || reportQuery.isLoading) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-16 text-center text-on-surface-muted">
        <Loader2 className="mx-auto h-7 w-7 animate-spin text-primary" />
        <p className="mt-3 text-[15px]">Loading security report...</p>
      </div>
    );
  }

  if (!token) {
    return (
      <ReportNoticeCard
        icon={
          <Lock className="mx-auto h-10 w-10 text-warn" aria-hidden="true" />
        }
        title="Report Access Token Required"
        message="Public scan reports require the private capability token from the browser session that created the scan."
      />
    );
  }

  if (revokeMutation.isSuccess) {
    return (
      <ReportNoticeCard
        icon={
          <ShieldOff
            className="mx-auto h-10 w-10 text-on-surface-muted"
            aria-hidden="true"
          />
        }
        title="Report Access Revoked"
        message="This report token has been permanently revoked."
      />
    );
  }

  if (reportQuery.error) {
    const err = reportQuery.error;
    const isDenied = err instanceof ApiError && err.statusCode === 403;
    return (
      <ReportNoticeCard
        icon={
          <AlertTriangle
            className="mx-auto h-10 w-10 text-error"
            aria-hidden="true"
          />
        }
        title={
          isDenied
            ? 'Report Access Denied or Expired'
            : 'Unable to Load Report'
        }
        message={
          err instanceof Error ? err.message : 'Unexpected error occurred.'
        }
      />
    );
  }

  const report = reportQuery.data;
  if (!report) {
    return null;
  }

  const limitations = report.summary?.limitations ?? [];
  const scannedAt = report.completedAt ?? report.requestedAt;

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 sm:px-8">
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

          <div className="flex flex-wrap items-center gap-3">
            <Link href="/">
              <Button variant="primary" size="sm">
                <RotateCcw className="h-4 w-4" aria-hidden="true" />
                <span>Run New Scan</span>
              </Button>
            </Link>
            <Button
              variant="secondary"
              size="sm"
              disabled={revokeMutation.isPending}
              onClick={() => revokeMutation.mutate()}
            >
              Revoke Access
            </Button>
          </div>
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
              : 'Unavailable'}
          </p>
          <p className="mt-1 text-[13px] text-on-surface-subtle">
            MX, MTA-STS, TLS-RPT &amp; Blocklist checks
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
            SPF, DKIM, DMARC, CAA, DNSSEC &amp; Domain Risk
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
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
            <div>
              <h2 className="text-[16px] font-semibold">
                Partial Scan Completeness — Unassessed Checks Are Excluded From
                Penalties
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

      {/* 12-Check Diagnostic Breakdown */}
      <section aria-labelledby="checks-heading">
        <div className="mb-3 flex items-center justify-between">
          <h2 id="checks-heading" className="text-[22px] font-semibold">
            12-Check Diagnostic Breakdown
          </h2>
          <span className="text-[13px] text-on-surface-muted">
            Click any row to inspect observed DNS evidence
          </span>
        </div>
        <Card className="overflow-hidden p-0">
          {report.checks.length > 0 ? (
            report.checks.map((check) => (
              <CheckRow key={check.checkType} check={check} />
            ))
          ) : (
            <div className="p-6 text-[14px] text-on-surface-muted">
              No check records were persisted for this scan.
            </div>
          )}
        </Card>
      </section>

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
