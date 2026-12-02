'use client';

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
import { useEffect, useState } from 'react';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import {
  usePublicScanStatusQuery,
  useRevokePublicScanMutation,
} from '@/features/scanner/hooks/use-public-scan';
import { ApiError } from '@/lib/api/client';
import { getScanToken } from '@/lib/auth/scan-token-store';
import { DIAGNOSTIC_CHECKS } from '@/lib/constants/checks';

function renderCheckStatusIcon(isComplete: boolean, isFailed: boolean) {
  if (isComplete) {
    return <CheckCircle2 className="h-5 w-5 text-pass" aria-hidden="true" />;
  }
  if (isFailed) {
    return (
      <Clock
        className="h-5 w-5 text-on-surface-muted"
        aria-hidden="true"
      />
    );
  }
  return (
    <Loader2
      className="h-5 w-5 animate-spin text-primary"
      aria-hidden="true"
    />
  );
}

export function ScanProgressTracker({ scanId }: Readonly<{ scanId: string }>) {
  const router = useRouter();
  const [token, setToken] = useState<string | null | undefined>(undefined);

  useEffect(() => {
    setToken(getScanToken(scanId));
  }, [scanId]);

  const statusQuery = usePublicScanStatusQuery(scanId, token ?? null);
  const revokeMutation = useRevokePublicScanMutation(scanId, token ?? null);

  useEffect(() => {
    const status = statusQuery.data?.status;
    if (status === 'COMPLETE' || status === 'PARTIAL') {
      router.replace(`/scans/${scanId}/report`);
    }
  }, [statusQuery.data?.status, router, scanId]);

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
            <Link href="/">
              <Button>Run a New Scan</Button>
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
            <Link href="/">
              <Button>Run a New Scan</Button>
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
            <Link href="/">
              <Button>Run a New Scan</Button>
            </Link>
          </div>
        </Card>
      </div>
    );
  }

  const data = statusQuery.data;
  const progress = data?.progressPercent ?? 15;
  const isFailed = data?.status === 'FAILED';

  return (
    <div className="mx-auto max-w-4xl px-4 py-10 sm:px-8">
      <Card variant="elevated">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <p className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
              Live Domain Diagnostics
            </p>
            <h1 className="mt-1 font-mono text-[24px] font-semibold text-on-surface">
              {data?.domain ?? 'Loading domain...'}
            </h1>
          </div>
          <div className="flex items-center gap-3">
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
            <span>
              {isFailed
                ? 'Scan failed'
                : 'Running real DNS, HTTPS MTA-STS, and RDAP checks...'}
            </span>
            <span className="font-mono">{progress}%</span>
          </div>
          <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-surface-muted">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                isFailed ? 'bg-error' : 'bg-primary'
              }`}
              style={{ width: `${Math.max(8, progress)}%` }}
            />
          </div>
        </div>

        {isFailed && (
          <div className="mt-5 rounded-lg border border-error/30 bg-error-container p-4 text-[14px] text-on-error-container">
            <p className="font-semibold">Scan could not complete</p>
            <p className="mt-1">
              {data?.failureReason ??
                'The background scanner encountered an error.'}
            </p>
            <div className="mt-3 flex flex-wrap gap-2.5">
              <Link href={`/scans/${scanId}/report`}>
                <Button size="sm" variant="secondary">
                  View Report Details
                </Button>
              </Link>
              <Link href="/">
                <Button size="sm">Try Another Scan</Button>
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
            This scan is protected by a private capability token stored only in
            your current browser session (`X-Scan-Token`) and expires
            automatically.
          </span>
        </div>
      </Card>

      <div className="mt-8 grid grid-cols-1 gap-4 md:grid-cols-2">
        {DIAGNOSTIC_CHECKS.map((check) => {
          const isComplete =
            data?.status === 'COMPLETE' || data?.status === 'PARTIAL';
          return (
            <Card key={check.checkType} className="p-4">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-[15px] font-semibold text-on-surface">
                    {check.label}
                  </h2>
                  <p className="font-mono text-[12px] text-on-surface-muted">
                    {check.recordHint}
                  </p>
                </div>
                {renderCheckStatusIcon(isComplete, isFailed)}
              </div>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
