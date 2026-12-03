'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  BookmarkPlus,
  CheckCircle2,
  FileText,
  Link2,
  Radar,
  Search,
  Wrench,
  X,
} from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { DashboardShell } from '@/components/layout/dashboard-shell';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { fetchPublicScanStatus } from '@/features/scanner/api/public-scan.api';
import { useCreateOrgScanMutation } from '@/features/scanner/hooks/use-public-scan';
import { apiRequest } from '@/lib/api/client';
import {
  listStoredScanTokens,
  removeScanToken,
} from '@/lib/auth/scan-token-store';
import { PublicScanStatus } from '@/types/public-scan';

interface ScanHistoryItem {
  scanId: string;
  domain: string;
  domainId: string | null;
  status: string;
  scoreTotal: number | null;
  scoreDelivery: number | null;
  scoreSecurity: number | null;
  grade: string | null;
  createdAt: string;
  completedAt: string | null;
}

interface ScanHistoryResponse {
  items: ScanHistoryItem[];
  total: number;
  page: number;
  limit: number;
}

interface ManagedDomainSummary {
  id: string;
  name: string;
  isVerified: boolean;
}

interface AlertsSummary {
  total: number;
}

interface BrowserUnclaimedScan {
  scanId: string;
  token: string;
  domain: string;
  status: PublicScanStatus;
}

const UNCLAIMED_PAGE_SIZE = 5;

function DashboardOverviewContent({ activeOrgId }: Readonly<{ activeOrgId: string }>) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [quickDomain, setQuickDomain] = useState('');
  const [quickScanErr, setQuickScanErr] = useState<string | null>(null);
  const orgScanMutation = useCreateOrgScanMutation(activeOrgId);
  const [domainFilter, setDomainFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [gradeFilter, setGradeFilter] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [unclaimedScans, setUnclaimedScans] = useState<BrowserUnclaimedScan[]>(
    [],
  );
  const [unclaimedPage, setUnclaimedPage] = useState(1);
  const [claimMsg, setClaimMsg] = useState<string | null>(null);
  const [claimErr, setClaimErr] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const stored = listStoredScanTokens();
    if (stored.length === 0) {
      return;
    }

    Promise.all(
      stored.map(async ({ scanId, token }) => {
        try {
          const status = await fetchPublicScanStatus(scanId, token);
          return {
            scanId,
            token,
            domain: status.domain,
            status: status.status,
          };
        } catch {
          removeScanToken(scanId);
          return null;
        }
      }),
    ).then((resolved) => {
      if (!cancelled) {
        setUnclaimedScans(
          resolved.filter(
            (item): item is BrowserUnclaimedScan => item !== null,
          ),
        );
      }
    });

    return () => {
      cancelled = true;
    };
  }, []);

  const params = new URLSearchParams({
    organisationId: activeOrgId,
    limit: String(pageSize),
    page: String(page),
  });
  if (domainFilter.trim()) params.set('domain', domainFilter.trim());
  if (statusFilter) params.set('status', statusFilter);
  if (gradeFilter) params.set('grade', gradeFilter);

  const scansQuery = useQuery({
    queryKey: [
      'scans',
      activeOrgId,
      domainFilter,
      statusFilter,
      gradeFilter,
      page,
      pageSize,
    ],
    queryFn: () => apiRequest<ScanHistoryResponse>(`/scans?${params.toString()}`),
  });

  const domainsQuery = useQuery({
    queryKey: ['domains', activeOrgId],
    queryFn: () =>
      apiRequest<ManagedDomainSummary[]>(`/organisations/${activeOrgId}/domains`),
  });

  const alertsQuery = useQuery({
    queryKey: ['alerts-count', activeOrgId],
    queryFn: () =>
      apiRequest<AlertsSummary>(
        `/organisations/${activeOrgId}/notifications/alerts?status=PENDING&limit=1`,
      ),
  });

  const claimMutation = useMutation({
    mutationFn: ({ scanId, token }: { scanId: string; token: string }) =>
      apiRequest<{ scanId: string; alreadyClaimed: boolean }>(
        `/scans/${encodeURIComponent(scanId)}/claim`,
        {
          method: 'POST',
          body: {
            capabilityToken: token,
            organisationId: activeOrgId,
          },
        },
      ),
    onSuccess: (res, variables) => {
      removeScanToken(variables.scanId);
      setUnclaimedScans((prev) =>
        prev.filter((item) => item.scanId !== variables.scanId),
      );
      setClaimErr(null);
      setClaimMsg(
        res.alreadyClaimed
          ? 'Scan was already saved to this organisation.'
          : 'Scan saved to your organisation history.',
      );
      void queryClient.invalidateQueries({ queryKey: ['scans', activeOrgId] });
    },
    onError: (err: unknown) => {
      setClaimMsg(null);
      setClaimErr(err instanceof Error ? err.message : 'Unable to save scan.');
    },
  });

  const linkDomainMutation = useMutation({
    mutationFn: ({ scanId, domainId }: { scanId: string; domainId: string }) =>
      apiRequest(`/scans/${scanId}/link-domain`, {
        method: 'POST',
        body: { domainId },
      }),
    onSuccess: () => {
      setClaimErr(null);
      setClaimMsg('Scan linked to managed domain.');
      void queryClient.invalidateQueries({ queryKey: ['scans', activeOrgId] });
    },
    onError: (err: unknown) => {
      setClaimMsg(null);
      setClaimErr(err instanceof Error ? err.message : 'Unable to link domain.');
    },
  });

  const scans = scansQuery.data?.items ?? [];
  const domains = domainsQuery.data ?? [];
  const verifiedDomains = domains.filter((d) => d.isVerified).length;
  const scoredScans = scans.filter((s) => typeof s.scoreTotal === 'number');
  const avgScore =
    scoredScans.length > 0
      ? Math.round(
          scoredScans.reduce((acc, s) => acc + (s.scoreTotal ?? 0), 0) /
            scoredScans.length,
        )
      : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-[28px] font-bold text-on-surface">
            Workspace Overview &amp; Scan History
          </h1>
          <p className="mt-1 text-[14px] text-on-surface-subtle">
            Claimed scans, managed domains, and email security posture for your
            organisation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const target = quickDomain.trim();
              if (!target) return;
              setQuickScanErr(null);
              try {
                const res = await orgScanMutation.mutateAsync(target);
                router.push(`/scans/${res.scanId}`);
              } catch (err: unknown) {
                setQuickScanErr(
                  err instanceof Error ? err.message : 'Unable to start scan.',
                );
              }
            }}
            className="flex items-center gap-2"
          >
            <input
              type="text"
              required
              aria-label="Scan domain in workspace"
              value={quickDomain}
              onChange={(e) => setQuickDomain(e.target.value)}
              placeholder="Scan a domain (e.g. mystore.com)"
              className="w-52 rounded-lg border border-outline bg-surface px-3 py-1.5 font-mono text-[13px] text-on-surface focus:border-primary focus:outline-none sm:w-60"
            />
            <Button
              type="submit"
              size="sm"
              disabled={orgScanMutation.isPending}
            >
              <Radar className="h-4 w-4" aria-hidden="true" />
              <span>
                {orgScanMutation.isPending ? 'Starting...' : 'Run Scan'}
              </span>
            </Button>
          </form>
          <Link href="/dashboard/domains">
            <Button variant="secondary" size="sm">
              Manage Domains
            </Button>
          </Link>
        </div>
      </div>

      {quickScanErr && (
        <div
          role="alert"
          className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] text-on-error-container"
        >
          {quickScanErr}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
            Managed Domains
          </p>
          <p className="mt-2 text-[28px] font-bold text-on-surface">
            {domains.length}
          </p>
          <p className="mt-1 text-[12px] text-on-surface-subtle">
            {verifiedDomains} DNS-verified
          </p>
        </Card>
        <Card>
          <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
            Avg Health Score
          </p>
          <p className="mt-2 text-[28px] font-bold text-on-surface">
            {avgScore !== null ? `${avgScore}/100` : '—'}
          </p>
          <p className="mt-1 text-[12px] text-on-surface-subtle">
            Across {scoredScans.length} scored scan(s)
          </p>
        </Card>
        <Card>
          <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
            Claimed Scans
          </p>
          <p className="mt-2 text-[28px] font-bold text-on-surface">
            {scansQuery.data?.total ?? 0}
          </p>
          <p className="mt-1 text-[12px] text-on-surface-subtle">
            Saved to organisation
          </p>
        </Card>
        <Card>
          <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
            Pending Alerts
          </p>
          <p className="mt-2 text-[28px] font-bold text-on-surface">
            {alertsQuery.data?.total ?? 0}
          </p>
          <Link
            href="/dashboard/notifications"
            className="mt-1 inline-block text-[12px] font-semibold text-primary hover:underline"
          >
            View alerts →
          </Link>
        </Card>
      </div>

      {/* Unsaved Browser Scans (conditional — only shown when localStorage has unclaimed tokens) */}
      {(() => {
        const claimedIds = new Set(scans.map((s) => s.scanId));
        const pendingBrowserScans = unclaimedScans.filter(
          (item) => !claimedIds.has(item.scanId),
        );
        if (pendingBrowserScans.length === 0 && !claimErr && !claimMsg) {
          return null;
        }
        const unclaimedTotalPages = Math.max(
          1,
          Math.ceil(pendingBrowserScans.length / UNCLAIMED_PAGE_SIZE),
        );
        const safeUnclaimedPage = Math.min(unclaimedPage, unclaimedTotalPages);
        const startIdx = (safeUnclaimedPage - 1) * UNCLAIMED_PAGE_SIZE;
        const visibleUnclaimed = pendingBrowserScans.slice(
          startIdx,
          startIdx + UNCLAIMED_PAGE_SIZE,
        );

        return (
          <Card>
            {pendingBrowserScans.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <BookmarkPlus
                    className="h-4 w-4 text-primary"
                    aria-hidden="true"
                  />
                  <h2 className="text-[16px] font-semibold text-on-surface">
                    Unsaved scans from this browser ({pendingBrowserScans.length})
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    for (const item of pendingBrowserScans) {
                      removeScanToken(item.scanId);
                    }
                    setUnclaimedScans([]);
                    setUnclaimedPage(1);
                  }}
                  className="text-[12px] font-medium text-on-surface-muted hover:text-on-surface hover:underline"
                >
                  Dismiss all
                </button>
              </div>
            )}
            {pendingBrowserScans.length > 0 && (
              <p className="mt-1 text-[13px] text-on-surface-subtle">
                Save recent public scans run in this browser permanently to your
                organisation.
              </p>
            )}

            {claimErr && (
              <div className="mt-3 rounded-lg border border-error/30 bg-error-container p-3 text-[13px] text-on-error-container">
                {claimErr}
              </div>
            )}
            {claimMsg && (
              <div className="mt-3 flex items-center gap-2 rounded-lg border border-pass/30 bg-pass-container p-3 text-[13px] text-on-pass-container">
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{claimMsg}</span>
              </div>
            )}

            {visibleUnclaimed.length > 0 && (
              <div className="mt-4 space-y-2.5">
                {visibleUnclaimed.map((item) => (
                  <div
                    key={item.scanId}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-outline-subtle bg-surface-subtle px-4 py-3"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="truncate font-mono text-[14px] font-semibold text-on-surface">
                        {item.domain}
                      </span>
                      <StatusBadge status={item.status} />
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        size="sm"
                        disabled={claimMutation.isPending}
                        onClick={() =>
                          claimMutation.mutate({
                            scanId: item.scanId,
                            token: item.token,
                          })
                        }
                      >
                        {claimMutation.isPending
                          ? 'Saving...'
                          : 'Save to Organisation'}
                      </Button>
                      <button
                        type="button"
                        aria-label={`Dismiss ${item.domain}`}
                        onClick={() => {
                          removeScanToken(item.scanId);
                          setUnclaimedScans((prev) =>
                            prev.filter((x) => x.scanId !== item.scanId),
                          );
                        }}
                        className="rounded-lg p-1.5 text-on-surface-muted hover:bg-surface-muted hover:text-on-surface"
                      >
                        <X className="h-4 w-4" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {unclaimedTotalPages > 1 && (
              <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-outline-subtle pt-3 text-[12px] text-on-surface-muted">
                <span>
                  Showing {startIdx + 1}–
                  {Math.min(
                    startIdx + UNCLAIMED_PAGE_SIZE,
                    pendingBrowserScans.length,
                  )}{' '}
                  of {pendingBrowserScans.length} (Page {safeUnclaimedPage} of{' '}
                  {unclaimedTotalPages})
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={safeUnclaimedPage <= 1}
                    onClick={() =>
                      setUnclaimedPage((p) => Math.max(1, p - 1))
                    }
                  >
                    Previous
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={safeUnclaimedPage >= unclaimedTotalPages}
                    onClick={() =>
                      setUnclaimedPage((p) =>
                        Math.min(unclaimedTotalPages, p + 1),
                      )
                    }
                  >
                    Next
                  </Button>
                </div>
              </div>
            )}
          </Card>
        );
      })()}

      {/* Scan History Table */}
      <Card className="p-0 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-outline-subtle px-5 py-4">
          <h2 className="text-[16px] font-semibold text-on-surface">
            Saved Scan History
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex items-center">
              <Search
                className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-on-surface-muted"
                aria-hidden="true"
              />
              <input
                type="text"
                value={domainFilter}
                onChange={(e) => {
                  setDomainFilter(e.target.value);
                  setPage(1);
                }}
                placeholder="Filter domain..."
                className="rounded-lg border border-outline bg-surface py-1.5 pl-8 pr-3 text-[13px] text-on-surface focus:border-primary focus:outline-none"
              />
            </div>
            <select
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-lg border border-outline bg-surface px-2.5 py-1.5 text-[13px] text-on-surface"
            >
              <option value="">All Statuses</option>
              <option value="COMPLETE">COMPLETE</option>
              <option value="PARTIAL">PARTIAL</option>
              <option value="FAILED">FAILED</option>
            </select>
            <select
              aria-label="Filter by grade"
              value={gradeFilter}
              onChange={(e) => {
                setGradeFilter(e.target.value);
                setPage(1);
              }}
              className="rounded-lg border border-outline bg-surface px-2.5 py-1.5 text-[13px] text-on-surface"
            >
              <option value="">All Grades</option>
              {['A', 'B', 'C', 'D', 'E', 'F'].map((g) => (
                <option key={g} value={g}>
                  Grade {g}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase text-on-surface-muted">
              <tr>
                <th className="px-5 py-3">Domain</th>
                <th className="px-5 py-3">Score / Grade</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Date</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline-subtle">
              {scans.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-5 py-10 text-center text-on-surface-muted"
                  >
                    No claimed scans yet. Run a public scan and claim it above
                    to track history here.
                  </td>
                </tr>
              ) : (
                scans.map((scan) => {
                  const matchedDomain = !scan.domainId
                    ? domains.find(
                        (d) => d.name.toLowerCase() === scan.domain.toLowerCase(),
                      )
                    : undefined;

                  return (
                    <tr key={scan.scanId} className="hover:bg-surface-subtle/60">
                      <td className="px-5 py-3.5 font-mono font-semibold text-on-surface">
                        <div className="flex items-center gap-2">
                          <span>{scan.domain}</span>
                          {scan.domainId && (
                            <Link
                              href={`/dashboard/domains/${scan.domainId}`}
                              className="rounded bg-primary-container px-1.5 py-0.5 font-sans text-[10px] font-semibold text-on-primary-container hover:underline"
                            >
                              Managed
                            </Link>
                          )}
                        </div>
                      </td>
                      <td className="px-5 py-3.5 font-mono">
                        {scan.scoreTotal !== null
                          ? `${scan.scoreTotal}/100 (${scan.grade ?? '—'})`
                          : '—'}
                      </td>
                      <td className="px-5 py-3.5">
                        <StatusBadge
                          status={
                            scan.status === 'COMPLETE'
                              ? 'PASS'
                              : scan.status === 'PARTIAL'
                                ? 'WARN'
                                : 'FAIL'
                          }
                        />
                      </td>
                      <td className="px-5 py-3.5 text-on-surface-subtle">
                        {new Date(scan.createdAt).toLocaleDateString()}
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <div className="inline-flex items-center gap-2">
                          {matchedDomain && (
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={linkDomainMutation.isPending}
                              onClick={() =>
                                linkDomainMutation.mutate({
                                  scanId: scan.scanId,
                                  domainId: matchedDomain.id,
                                })
                              }
                            >
                              <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Link Domain</span>
                            </Button>
                          )}
                          <Link href={`/dashboard/scans/${scan.scanId}`}>
                            <Button size="sm" variant="secondary">
                              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>View Report</span>
                            </Button>
                          </Link>
                          <Link href={`/dashboard/fix-wizard/${scan.scanId}`}>
                            <Button size="sm" variant="secondary">
                              <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Fix Wizard</span>
                            </Button>
                          </Link>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {(scansQuery.data?.total ?? 0) > 0 && (() => {
          const total = scansQuery.data?.total ?? 0;
          const totalPages = Math.max(1, Math.ceil(total / pageSize));
          const rangeStart = (page - 1) * pageSize + 1;
          const rangeEnd = Math.min(page * pageSize, total);
          return (
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-outline-subtle px-5 py-3 text-[13px]">
              <span className="text-on-surface-muted">
                Showing {rangeStart}–{rangeEnd} of {total} (Page {page} of{' '}
                {totalPages})
              </span>
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex items-center gap-1.5 text-[12px] text-on-surface-muted">
                  <span>Per page</span>
                  <select
                    aria-label="Scans per page"
                    value={pageSize}
                    onChange={(e) => {
                      setPageSize(Number(e.target.value));
                      setPage(1);
                    }}
                    className="h-8 rounded-md border border-outline bg-surface px-2 text-[12px] text-on-surface focus:border-primary focus:outline-none"
                  >
                    <option value={10}>10</option>
                    <option value={20}>20</option>
                    <option value={50}>50</option>
                  </select>
                </label>
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={page <= 1 || scansQuery.isFetching}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                  >
                    Previous
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={page >= totalPages || scansQuery.isFetching}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  >
                    Next
                  </Button>
                </div>
              </div>
            </div>
          );
        })()}
      </Card>
    </div>
  );
}

export default function DashboardHistoryPage() {
  return (
    <DashboardShell>
      {({ activeOrgId }) => (
        <DashboardOverviewContent activeOrgId={activeOrgId} />
      )}
    </DashboardShell>
  );
}
