'use client';

import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, Loader2, Wrench } from 'lucide-react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { DashboardShell } from '@/components/layout/dashboard-shell';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { ScanReportBody } from '@/features/reports/components/scan-report-body';
import { apiRequest } from '@/lib/api/client';
import { PublicScanReportResponse } from '@/types/public-scan';

function AuthenticatedScanReportContent({ scanId }: Readonly<{ scanId: string }>) {
  const reportQuery = useQuery({
    queryKey: ['authenticated-scan-report', scanId],
    queryFn: () =>
      apiRequest<PublicScanReportResponse>(`/scans/${scanId}/report`),
  });

  if (reportQuery.isLoading) {
    return (
      <div className="flex flex-col items-center justify-center py-24 text-on-surface-muted">
        <Loader2 className="h-7 w-7 animate-spin text-primary" />
        <p className="mt-3 text-[14px]">Loading claimed scan report...</p>
      </div>
    );
  }

  if (reportQuery.error || !reportQuery.data) {
    return (
      <Card className="mx-auto max-w-xl text-center">
        <AlertTriangle
          className="mx-auto h-10 w-10 text-error"
          aria-hidden="true"
        />
        <h1 className="mt-4 text-[20px] font-bold text-on-surface">
          Unable to Load Scan Report
        </h1>
        <p className="mt-2 text-[14px] text-on-surface-subtle">
          {reportQuery.error instanceof Error
            ? reportQuery.error.message
            : 'Scan report not found or you do not have access.'}
        </p>
        <div className="mt-6 flex justify-center">
          <Link href="/dashboard">
            <Button variant="secondary">Back to Dashboard</Button>
          </Link>
        </div>
      </Card>
    );
  }

  return (
    <ScanReportBody
      report={reportQuery.data}
      actions={
        <>
          <Link href="/dashboard">
            <Button variant="secondary" size="sm">
              <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              <span>Dashboard</span>
            </Button>
          </Link>
          <Link href={`/dashboard/fix-wizard/${scanId}`}>
            <Button variant="primary" size="sm">
              <Wrench className="h-4 w-4" aria-hidden="true" />
              <span>Guided Fix Wizard</span>
            </Button>
          </Link>
        </>
      }
    />
  );
}

export default function DashboardScanReportPage() {
  const params = useParams<{ scanId: string }>();

  return (
    <DashboardShell>
      {() => <AuthenticatedScanReportContent scanId={params.scanId} />}
    </DashboardShell>
  );
}
