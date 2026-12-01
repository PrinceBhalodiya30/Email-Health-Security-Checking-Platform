import { Info, Radar, Search } from 'lucide-react';
import Link from 'next/link';
import { DashboardSidebar } from '@/components/layout/dashboard-sidebar';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';

export default function DashboardHistoryPage() {
  return (
    <div className="flex min-h-screen flex-col bg-surface-subtle lg:flex-row">
      <DashboardSidebar />

      <main className="flex-1 px-4 py-8 sm:px-8">
        <div className="mx-auto max-w-6xl space-y-6">
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
            <div>
              <h1 className="text-[28px] font-bold text-on-surface">
                Scan History
              </h1>
              <p className="mt-1 text-[14px] text-on-surface-subtle">
                Organisation-isolated scan history, saved domains, and posture
                tracking.
              </p>
            </div>
            <Link href="/">
              <Button size="sm">
                <Radar className="h-4 w-4" aria-hidden="true" />
                <span>Run Public Scan</span>
              </Button>
            </Link>
          </div>

          <div className="flex items-start gap-3 rounded-xl border border-primary/25 bg-primary-container p-4 text-[14px] text-on-primary-container">
            <Info className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-semibold">
                Authenticated Dashboard Pending Backend Phase 7 &amp; 8
              </p>
              <p className="mt-0.5 text-[13px]">
                Tenant-isolated <code>ReportHistoryService</code> is prepared in
                the backend, and will connect here once Phase 7 magic-link
                authentication and Phase 8 domain ownership guards are enabled.
              </p>
            </div>
          </div>

          {/* KPI Summary Row */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                Saved Domains
              </p>
              <p className="mt-2 text-[28px] font-bold text-on-surface">—</p>
            </Card>
            <Card>
              <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                Avg Security Score
              </p>
              <p className="mt-2 text-[28px] font-bold text-on-surface">—</p>
            </Card>
            <Card>
              <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                Open High Findings
              </p>
              <p className="mt-2 text-[28px] font-bold text-on-surface">—</p>
            </Card>
            <Card>
              <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                Monitored Domains
              </p>
              <p className="mt-2 text-[28px] font-bold text-on-surface">—</p>
            </Card>
          </div>

          {/* Filter Bar */}
          <Card className="p-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <div className="relative flex items-center lg:col-span-2">
                <Search
                  className="pointer-events-none absolute left-3 h-4 w-4 text-on-surface-muted"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  disabled
                  placeholder="Filter by domain (e.g. shop.example.com)"
                  className="w-full rounded-lg border border-outline bg-surface-muted py-2 pl-9 pr-3 text-[13px] text-on-surface-muted"
                />
              </div>
              <select
                disabled
                aria-label="Filter by status"
                className="rounded-lg border border-outline bg-surface-muted px-3 py-2 text-[13px] text-on-surface-muted"
              >
                <option>All Statuses</option>
              </select>
              <select
                disabled
                aria-label="Filter by grade"
                className="rounded-lg border border-outline bg-surface-muted px-3 py-2 text-[13px] text-on-surface-muted"
              >
                <option>All Grades</option>
              </select>
              <select
                disabled
                aria-label="Sort scans"
                className="rounded-lg border border-outline bg-surface-muted px-3 py-2 text-[13px] text-on-surface-muted"
              >
                <option>Newest First</option>
              </select>
            </div>
          </Card>

          {/* Empty / Unauthenticated State */}
          <Card className="py-12 text-center">
            <h2 className="text-[18px] font-semibold text-on-surface">
              Sign in Required to View Organisation Scan History
            </h2>
            <p className="mx-auto mt-2 max-w-lg text-[14px] text-on-surface-subtle">
              Scan history is strictly isolated per authenticated organisation.
              Meanwhile, you can run any number of free public domain scans.
            </p>
            <div className="mt-6 flex justify-center gap-3">
              <Link href="/">
                <Button>Go to Public Scanner</Button>
              </Link>
              <Link href="/login">
                <Button variant="secondary">Sign In</Button>
              </Link>
            </div>
          </Card>
        </div>
      </main>
    </div>
  );
}
