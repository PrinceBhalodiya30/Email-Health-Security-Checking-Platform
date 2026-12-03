'use client';

import { useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  Lock,
  ShieldOff,
} from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { StatusBadge } from '@/components/ui/badge';
import { Button, getButtonClassName } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { useAuthSession } from '@/features/auth/use-auth';
import {
  usePublicScanStatusQuery,
  useRevokePublicScanMutation,
} from '@/features/scanner/hooks/use-public-scan';
import { ApiError, apiRequest } from '@/lib/api/client';
import {
  clearPendingClaimScan,
  getPendingClaimScan,
  getScanToken,
  removeScanToken,
} from '@/lib/auth/scan-token-store';
import { DIAGNOSTIC_CHECKS } from '@/lib/constants/checks';

type CheckStepState = 'done' | 'active' | 'waiting';

function renderCheckStepIcon(state: CheckStepState) {
  if (state === 'done') {
    return (
      <CheckCircle2 className="h-5 w-5 shrink-0 text-pass" aria-hidden="true" />
    );
  }
  if (state === 'active') {
    return (
      <Loader2
        className="h-5 w-5 shrink-0 animate-spin text-primary"
        aria-hidden="true"
      />
    );
  }
  return (
    <Clock
      className="h-5 w-5 shrink-0 text-on-surface-muted"
      aria-hidden="true"
    />
  );
}

function getCheckStepLabel(state: CheckStepState) {
  if (state === 'done') {
    return 'Done';
  }
  if (state === 'active') {
    return 'Checking...';
  }
  return 'Waiting';
}

export function ScanProgressTracker({ scanId }: Readonly<{ scanId: string }>) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [token, setToken] = useState<string | null | undefined>(undefined);
  const claimingRef = useRef(false);
  const authQuery = useAuthSession();

  useEffect(() => {
    setToken(getScanToken(scanId));
  }, [scanId]);

  const statusQuery = usePublicScanStatusQuery(scanId, token ?? null);
  const revokeMutation = useRevokePublicScanMutation(scanId, token ?? null);

  useEffect(() => {
    const status = statusQuery.data?.status;
    if (status !== 'COMPLETE' && status !== 'PARTIAL') {
      return;
    }

    const pendingClaim = getPendingClaimScan();
    const activeOrgId =
      authQuery.data?.activeOrganisationId ??
      authQuery.data?.defaultOrganisationId ??
      authQuery.data?.memberships?.[0]?.organisationId ??
      '';

    if (pendingClaim === scanId && token && activeOrgId && !claimingRef.current) {
      claimingRef.current = true;
      clearPendingClaimScan();
      void (async () => {
        try {
          await apiRequest(`/scans/${encodeURIComponent(scanId)}/claim`, {
            method: 'POST',
            body: {
              capabilityToken: token,
              organisationId: activeOrgId,
            },
          });
          removeScanToken(scanId);
          await queryClient.invalidateQueries({ queryKey: ['scans'] });
          router.replace(`/dashboard/scans/${scanId}`);
        } catch {
          router.replace(`/scans/${scanId}/report`);
        }
      })();
      return;
    }

    router.replace(`/scans/${scanId}/report`);
  }, [
    statusQuery.data?.status,
    authQuery.data,
    token,
    router,
    queryClient,
    scanId,
  ]);

  if (token === undefined) {
    return (
      <div className="mx-auto max-w-4xl px-4 py-16 text-center text-on-surface-muted">
        <Loader2 className="mx-auto h-7 w-7 animate-spin text-primary" />
        <p className="mt-3 text-[15px]">Verifying scan capability...</p>
      </div>
    );
  }

  if (!token) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-16">
        <Card variant="elevated" className="text-center">
          <Lock className="mx-auto h-10 w-10 text-warn" aria-hidden="true" />
          <h1 className="mt-4 text-[24px] font-semibold">
            Scan Access Token Missing or Expired
          </h1>
          <p className="mt-2 text-[15px] text-on-surface-subtle">
            Public scan reports require the private capability token created
            when you started the scan in this browser session.
          </p>
          <div className="mt-6 flex justify-center">
            <Link href="/" className={getButtonClassName('primary', 'md')}>
              Run a New Scan
            </Link>
          </div>
        </Card>
      </div>
    );
  }

  if (revokeMutation.isSuccess) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-16">
        <Card variant="elevated" className="text-center">
          <ShieldOff
            className="mx-auto h-10 w-10 text-on-surface-muted"
            aria-hidden="true"
          />
          <h1 className="mt-4 text-[24px] font-semibold">
            Report Access Revoked
          </h1>
          <p className="mt-2 text-[15px] text-on-surface-subtle">
            This scan&apos;s capability token has been revoked and can no longer
            be accessed.
          </p>
          <div className="mt-6 flex justify-center">
            <Link href="/" className={getButtonClassName('primary', 'md')}>
              Run a New Scan
            </Link>
          </div>
        </Card>
      </div>
    );
  }

  if (statusQuery.error) {
    const err = statusQuery.error;
    const isDenied = err instanceof ApiError && err.statusCode === 403;
    return (
      <div className="mx-auto max-w-2xl px-4 py-16">
        <Card variant="elevated" className="text-center">
          <AlertTriangle
            className="mx-auto h-10 w-10 text-error"
            aria-hidden="true"
          />
          <h1 className="mt-4 text-[24px] font-semibold">
            {isDenied
              ? 'Access Denied or Token Expired'
              : 'Unable to Load Scan Status'}
          </h1>
          <p className="mt-2 text-[15px] text-on-surface-subtle">
            {err instanceof Error ? err.message : 'Unexpected error occurred.'}
          </p>
          <div className="mt-6 flex justify-center">
            <Link href="/" className={getButtonClassName('primary', 'md')}>
              Run a New Scan
            </Link>
          </div>
        </Card>
      </div>
    );
  }

  const data = statusQuery.data;
  const isComplete =
    data?.status === 'COMPLETE' || data?.status === 'PARTIAL';
  const isFailed = data?.status === 'FAILED';
  const completedSet = new Set(data?.completedChecks ?? []);
  const totalChecks = data?.totalChecksCount ?? DIAGNOSTIC_CHECKS.length;
  const progress = data?.progressPercent ?? 0;

  let statusMessage = 'Waiting for scanner worker...';
  if (isFailed) {
    statusMessage = 'Scan failed';
  } else if (isComplete) {
    statusMessage = 'All checks complete — loading report...';
  } else if (data?.status === 'RUNNING') {
    statusMessage = `Running real DNS, HTTPS MTA-STS, and RDAP checks (${completedSet.size} of ${totalChecks} complete)...`;
  }

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 sm:px-8">
      <Card variant="elevated">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div className="min-w-0">
            <p className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
              Live Domain Diagnostics
            </p>
            <h1 className="mt-1 min-w-0 break-all font-mono text-[24px] font-semibold text-on-surface">
              {data?.domain ?? 'Loading domain...'}
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {data && <StatusBadge status={data.status} />}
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

        <div className="mt-6">
          <div className="flex items-center justify-between text-[13px] font-medium text-on-surface-subtle">
            <span>{statusMessage}</span>
            <span className="font-mono">{progress}%</span>
          </div>
          <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-surface-muted">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                isFailed ? 'bg-error' : 'bg-primary'
              }`}
              style={{ width: `${Math.max(4, progress)}%` }}
            />
          </div>
        </div>

        {isFailed && (
          <div className="mt-5 rounded-lg border border-error/30 bg-error-container p-4 text-[14px] text-on-error-container">
            <p className="font-semibold">
              {data?.failureReason?.toLowerCase().includes("doesn't exist")
                ? "This domain doesn't exist"
                : 'Scan could not complete'}
            </p>
            <p className="mt-1">
              {data?.failureReason ??
                'The background scanner encountered an error.'}
            </p>
            <div className="mt-3 flex flex-wrap gap-2.5">
              <Link
                href={`/scans/${scanId}/report`}
                className={getButtonClassName('secondary', 'sm')}
              >
                View Report Details
              </Link>
              <Link href="/" className={getButtonClassName('primary', 'sm')}>
                Try Another Scan
              </Link>
            </div>
          </div>
        )}

        <div className="mt-5 flex items-start gap-2.5 rounded-lg border border-outline-subtle bg-surface-subtle p-3.5 text-[13px] text-on-surface-subtle">
          <Lock
            className="mt-0.5 h-4 w-4 shrink-0 text-primary"
            aria-hidden="true"
          />
          <span>
            This scan is protected by a private access token stored only in your
            current browser session and expires automatically.
          </span>
        </div>
      </Card>

      <div className="mt-8 flex flex-col gap-3">
        {(() => {
          const activeIndex =
            !isComplete && !isFailed && data?.status === 'RUNNING'
              ? DIAGNOSTIC_CHECKS.findIndex(
                  (c) => !completedSet.has(c.checkType),
                )
              : -1;

          return DIAGNOSTIC_CHECKS.map((check, index) => {
            const isCheckDone =
              isComplete || completedSet.has(check.checkType);
            let stepState: CheckStepState = 'waiting';
            if (isCheckDone) {
              stepState = 'done';
            } else if (index === activeIndex) {
              stepState = 'active';
            }

            let cardClassName = 'p-4 transition-colors';
            if (stepState === 'active') {
              cardClassName =
                'p-4 border-primary/40 bg-primary/5 transition-colors';
            } else if (stepState === 'waiting') {
              cardClassName = 'p-4 opacity-75 transition-colors';
            }

            let labelClassName = 'text-[12px] font-medium text-on-surface-muted';
            if (stepState === 'done') {
              labelClassName = 'text-[12px] font-medium text-pass';
            } else if (stepState === 'active') {
              labelClassName = 'text-[12px] font-medium text-primary';
            }

            return (
              <Card key={check.checkType} className={cardClassName}>
                <div className="flex items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    {renderCheckStepIcon(stepState)}
                    <div className="min-w-0">
                      <h2 className="text-[15px] font-semibold text-on-surface">
                        {check.label}
                      </h2>
                      <p className="font-mono text-[12px] text-on-surface-muted">
                        {check.recordHint}
                      </p>
                    </div>
                  </div>
                  <span className={`shrink-0 ${labelClassName}`}>
                    {getCheckStepLabel(stepState)}
                  </span>
                </div>
              </Card>
            );
          });
        })()}
      </div>

      <p className="mt-4 text-center text-[12px] text-on-surface-muted">
        Your report will also include Domain Basics (web IPv4/IPv6 and nameserver hosting details) for quick context.
      </p>
    </div>
  );
}
