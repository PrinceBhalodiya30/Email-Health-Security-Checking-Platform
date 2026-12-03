'use client';

import { useQuery } from '@tanstack/react-query';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { AdminShell } from '@/components/layout/admin-shell';
import { StatusBadge } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { apiRequest } from '@/lib/api/client';

interface AdminOverview {
  totalUsers: number;
  totalOrganisations: number;
  totalDomains: number;
  verifiedDomains: number;
  totalScans: number;
  activeMonitors: number;
  pendingAlerts: number;
}

interface RecentScanRow {
  scanId: string;
  domain: string;
  status: string;
  scoreTotal: number | null;
  grade: string | null;
  organisationName: string | null;
  createdAt: string;
}

interface RecentAuditRow {
  id: string;
  action: string;
  entityType: string;
  actorEmail: string | null;
  createdAt: string;
}

function AdminOverviewContent() {
  const overviewQuery = useQuery({
    queryKey: ['admin-overview'],
    queryFn: () => apiRequest<AdminOverview>('/admin/overview'),
  });

  const recentScansQuery = useQuery({
    queryKey: ['admin-overview-scans'],
    queryFn: () =>
      apiRequest<{ items: RecentScanRow[] }>('/admin/scans?limit=5&page=1'),
  });

  const recentAuditQuery = useQuery({
    queryKey: ['admin-overview-audit'],
    queryFn: () =>
      apiRequest<{ items: RecentAuditRow[] }>(
        '/admin/audit-logs?limit=5&page=1',
      ),
  });

  const ov = overviewQuery.data;
  const recentScans = recentScansQuery.data?.items ?? [];
  const recentAudit = recentAuditQuery.data?.items ?? [];

  return (
    <>
      {overviewQuery.error && (
        <div
          role="alert"
          className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] font-medium text-on-error-container"
        >
          {overviewQuery.error instanceof Error
            ? overviewQuery.error.message
            : 'Unable to load platform overview metrics.'}
        </div>
      )}

      {/* 4 KPI Cards */}
      <section
        aria-label="Platform KPIs"
        className="grid grid-cols-1 items-stretch gap-5 sm:grid-cols-2 xl:grid-cols-4"
      >
        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Total Users
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {overviewQuery.isLoading ? '...' : (ov?.totalUsers ?? '—')}
          </span>
          <Link
            href="/admin/users"
            className="inline-flex items-center gap-1 text-[13px] font-medium text-primary hover:underline"
          >
            <span>Manage users &amp; roles</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </Card>

        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Organisations
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {overviewQuery.isLoading ? '...' : (ov?.totalOrganisations ?? '—')}
          </span>
          <Link
            href="/admin/organisations"
            className="inline-flex items-center gap-1 text-[13px] font-medium text-primary hover:underline"
          >
            <span>View workspaces</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </Card>

        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Total Scans
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {overviewQuery.isLoading ? '...' : (ov?.totalScans ?? '—')}
          </span>
          <Link
            href="/admin/organisations?tab=scans"
            className="inline-flex items-center gap-1 text-[13px] font-medium text-primary hover:underline"
          >
            <span>Public &amp; scheduled</span>
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </Card>

        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Verified Domains
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {overviewQuery.isLoading ? '...' : (ov?.verifiedDomains ?? '—')}
          </span>
          <span className="text-[13px] tabular-nums text-on-surface-muted">
            {ov?.totalDomains ?? 0} total · {ov?.activeMonitors ?? 0} monitors ·{' '}
            {ov?.pendingAlerts ?? 0} alerts
          </span>
        </Card>
      </section>

      {/* Recent Scans & Recent Audit Events */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card className="p-0 overflow-hidden">
          <div className="flex items-center justify-between border-b border-outline-subtle px-5 py-3.5">
            <h2 className="text-[15px] font-semibold text-on-surface">
              Latest Domain Scans
            </h2>
            <Link
              href="/admin/organisations?tab=scans"
              className="text-[12px] font-medium text-primary hover:underline"
            >
              View all →
            </Link>
          </div>
          <div className="divide-y divide-outline-subtle">
            {recentScansQuery.isLoading ? (
              <p className="px-5 py-6 text-[13px] text-on-surface-muted">
                Loading recent scans...
              </p>
            ) : recentScans.length === 0 ? (
              <p className="px-5 py-6 text-[13px] text-on-surface-muted">
                No scans recorded yet.
              </p>
            ) : (
              recentScans.map((s) => (
                <div
                  key={s.scanId}
                  className="flex items-center justify-between gap-3 px-5 py-3 text-[13px]"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono font-semibold text-on-surface">
                      {s.domain}
                    </p>
                    <p className="text-[12px] text-on-surface-muted">
                      {s.organisationName ?? 'Anonymous'} ·{' '}
                      {new Date(s.createdAt).toLocaleString()}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5">
                    {s.scoreTotal !== null && (
                      <span className="font-mono text-[12px] font-semibold text-on-surface">
                        {s.scoreTotal}/100 ({s.grade ?? '—'})
                      </span>
                    )}
                    <StatusBadge status={s.status} />
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        <Card className="p-0 overflow-hidden">
          <div className="flex items-center justify-between border-b border-outline-subtle px-5 py-3.5">
            <h2 className="text-[15px] font-semibold text-on-surface">
              Latest Audit Events
            </h2>
            <Link
              href="/admin/audit-logs"
              className="text-[12px] font-medium text-primary hover:underline"
            >
              View all →
            </Link>
          </div>
          <div className="divide-y divide-outline-subtle">
            {recentAuditQuery.isLoading ? (
              <p className="px-5 py-6 text-[13px] text-on-surface-muted">
                Loading audit events...
              </p>
            ) : recentAudit.length === 0 ? (
              <p className="px-5 py-6 text-[13px] text-on-surface-muted">
                No audit events recorded yet.
              </p>
            ) : (
              recentAudit.map((a) => (
                <div
                  key={a.id}
                  className="flex items-center justify-between gap-3 px-5 py-3 text-[13px]"
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-[12px] font-semibold text-on-surface">
                      {a.action}
                    </p>
                    <p className="truncate text-[12px] text-on-surface-muted">
                      {a.actorEmail ?? 'System'} · {a.entityType}
                    </p>
                  </div>
                  <span className="shrink-0 text-[12px] tabular-nums text-on-surface-muted">
                    {new Date(a.createdAt).toLocaleString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </>
  );
}

export default function AdminOverviewPage() {
  return (
    <AdminShell title="Platform Overview">
      {() => <AdminOverviewContent />}
    </AdminShell>
  );
}
