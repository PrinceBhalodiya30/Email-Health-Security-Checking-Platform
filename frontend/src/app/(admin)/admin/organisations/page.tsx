'use client';

import { useQuery } from '@tanstack/react-query';
import { Search, X } from 'lucide-react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState } from 'react';
import { AdminShell } from '@/components/layout/admin-shell';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Pagination } from '@/components/ui/pagination';
import { apiRequest } from '@/lib/api/client';

interface AdminOrgItem {
  id: string;
  name: string;
  createdAt: string;
  memberCount: number;
  pendingInviteCount?: number;
  domainCount: number;
  scanCount: number;
}

interface AdminOrgDetail {
  id: string;
  name: string;
  createdAt: string;
  members: Array<{
    id: string;
    userId: string;
    email: string;
    name: string | null;
    role: string;
    joinedAt: string;
  }>;
  pendingInvites: Array<{
    id: string;
    email: string;
    role: string;
    expiresAt: string;
  }>;
  domains: Array<{
    id: string;
    name: string;
    verifiedAt: string | null;
    currentScore: number | null;
    currentGrade: string | null;
  }>;
}

interface AdminScanItem {
  scanId: string;
  domain: string;
  status: string;
  scoreTotal: number | null;
  grade: string | null;
  isAnonymous: boolean;
  organisationName: string | null;
  failureReason: string | null;
  createdAt: string;
}

function OrganisationsAndScansContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const activeTab = searchParams.get('tab') === 'scans' ? 'scans' : 'orgs';

  const [orgSearch, setOrgSearch] = useState('');
  const [orgPage, setOrgPage] = useState(1);
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);

  const [scanSearch, setScanSearch] = useState('');
  const [scanStatus, setScanStatus] = useState('ALL');
  const [scanScope, setScanScope] = useState('ALL');
  const [scanPage, setScanPage] = useState(1);

  const SUB_LIST_PAGE_SIZE = 5;
  const [memberPage, setMemberPage] = useState(1);
  const [invitePage, setInvitePage] = useState(1);
  const [domainPage, setDomainPage] = useState(1);

  // Reset the detail sub-list pages whenever a different organisation is
  // selected (or the panel is closed).
  useEffect(() => {
    setMemberPage(1);
    setInvitePage(1);
    setDomainPage(1);
  }, [selectedOrgId]);

  const orgsQuery = useQuery({
    queryKey: ['admin-orgs', orgSearch, orgPage],
    queryFn: () => {
      const params = new URLSearchParams({
        limit: '20',
        page: String(orgPage),
      });
      if (orgSearch.trim()) params.set('search', orgSearch.trim());
      return apiRequest<{ items: AdminOrgItem[]; total: number }>(
        `/admin/organisations?${params.toString()}`,
      );
    },
  });

  const orgDetailQuery = useQuery({
    queryKey: ['admin-org-detail', selectedOrgId],
    queryFn: () =>
      apiRequest<AdminOrgDetail>(`/admin/organisations/${selectedOrgId}`),
    enabled: Boolean(selectedOrgId),
  });

  const scansQuery = useQuery({
    queryKey: ['admin-scans', scanSearch, scanStatus, scanScope, scanPage],
    queryFn: () => {
      const params = new URLSearchParams({
        limit: '20',
        page: String(scanPage),
      });
      if (scanSearch.trim()) params.set('search', scanSearch.trim());
      if (scanStatus !== 'ALL') params.set('status', scanStatus);
      if (scanScope !== 'ALL') params.set('scope', scanScope);
      return apiRequest<{ items: AdminScanItem[]; total: number }>(
        `/admin/scans?${params.toString()}`,
      );
    },
  });

  const orgs = orgsQuery.data?.items ?? [];
  const totalOrgs = orgsQuery.data?.total ?? 0;
  const scans = scansQuery.data?.items ?? [];
  const totalScans = scansQuery.data?.total ?? 0;

  return (
    <>
      {/* Tabbed View Switcher */}
      <div
        role="tablist"
        aria-label="Organisations and Global Scans"
        className="flex flex-wrap items-center justify-between gap-4 border-b border-outline-subtle"
      >
        <div className="flex items-center gap-2">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'orgs'}
            onClick={() => router.push('/admin/organisations')}
            className={`cursor-pointer border-b-2 px-4 py-2.5 text-[13px] font-semibold transition-colors ${
              activeTab === 'orgs'
                ? 'border-primary text-primary'
                : 'border-transparent text-on-surface-muted hover:text-on-surface'
            }`}
          >
            Organisations ({totalOrgs})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'scans'}
            onClick={() => router.push('/admin/organisations?tab=scans')}
            className={`cursor-pointer border-b-2 px-4 py-2.5 text-[13px] font-semibold transition-colors ${
              activeTab === 'scans'
                ? 'border-primary text-primary'
                : 'border-transparent text-on-surface-muted hover:text-on-surface'
            }`}
          >
            Recent Platform Scans ({totalScans})
          </button>
        </div>

        {activeTab === 'orgs' ? (
          <div className="relative mb-2 flex items-center">
            <Search
              className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-on-surface-muted"
              aria-hidden="true"
            />
            <input
              type="text"
              aria-label="Search organisations"
              value={orgSearch}
              onChange={(e) => {
                setOrgSearch(e.target.value);
                setOrgPage(1);
              }}
              placeholder="Search organisations..."
              className="rounded-lg border border-outline bg-surface py-1.5 pl-8 pr-3 text-[13px] text-on-surface focus:border-primary focus:outline-none"
            />
          </div>
        ) : (
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <div className="relative flex items-center">
              <Search
                className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-on-surface-muted"
                aria-hidden="true"
              />
              <input
                type="text"
                aria-label="Search scans by domain"
                value={scanSearch}
                onChange={(e) => {
                  setScanSearch(e.target.value);
                  setScanPage(1);
                }}
                placeholder="Search domain..."
                className="rounded-lg border border-outline bg-surface py-1.5 pl-8 pr-3 text-[13px] text-on-surface focus:border-primary focus:outline-none"
              />
            </div>
            <select
              aria-label="Filter scans by status"
              value={scanStatus}
              onChange={(e) => {
                setScanStatus(e.target.value);
                setScanPage(1);
              }}
              className="rounded-lg border border-outline bg-surface px-2.5 py-1.5 text-[13px] text-on-surface"
            >
              <option value="ALL">All Statuses</option>
              <option value="COMPLETE">COMPLETE</option>
              <option value="PARTIAL">PARTIAL</option>
              <option value="FAILED">FAILED</option>
              <option value="RUNNING">RUNNING</option>
              <option value="QUEUED">QUEUED</option>
            </select>
            <select
              aria-label="Filter scans by scope"
              value={scanScope}
              onChange={(e) => {
                setScanScope(e.target.value);
                setScanPage(1);
              }}
              className="rounded-lg border border-outline bg-surface px-2.5 py-1.5 text-[13px] text-on-surface"
            >
              <option value="ALL">All Scopes</option>
              <option value="organisation">Organisation</option>
              <option value="anonymous">Anonymous</option>
            </select>
          </div>
        )}
      </div>

      {/* Tab 1: Organisations Table */}
      {activeTab === 'orgs' && (
        <>
          {orgsQuery.error && (
            <div
              role="alert"
              className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] font-medium text-on-error-container"
            >
              {orgsQuery.error instanceof Error
                ? orgsQuery.error.message
                : 'Unable to load organisations.'}
            </div>
          )}

          {selectedOrgId && (
            <Card className="space-y-4">
              <div className="flex items-center justify-between gap-3">
                <h2 className="text-[16px] font-semibold text-on-surface">
                  {orgDetailQuery.data?.name ?? 'Organisation Details'}
                </h2>
                <button
                  type="button"
                  aria-label="Close organisation details"
                  onClick={() => setSelectedOrgId(null)}
                  className="rounded-lg p-1 text-on-surface-muted hover:bg-surface-muted hover:text-on-surface"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
              {orgDetailQuery.isLoading ? (
                <p className="text-[13px] text-on-surface-muted">
                  Loading organisation details...
                </p>
              ) : orgDetailQuery.error ? (
                <p className="text-[13px] text-error">
                  {orgDetailQuery.error instanceof Error
                    ? orgDetailQuery.error.message
                    : 'Unable to load organisation details.'}
                </p>
              ) : orgDetailQuery.data ? (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                  <div>
                    <h3 className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
                      Members ({orgDetailQuery.data.members.length})
                    </h3>
                    <ul className="mt-2 space-y-1.5 text-[12px]">
                      {orgDetailQuery.data.members
                        .slice(
                          (memberPage - 1) * SUB_LIST_PAGE_SIZE,
                          memberPage * SUB_LIST_PAGE_SIZE,
                        )
                        .map((m) => (
                          <li
                            key={m.id}
                            className="flex items-center justify-between gap-2 rounded bg-surface-subtle px-2.5 py-1.5"
                          >
                            <span className="truncate font-mono text-on-surface">
                              {m.email}
                            </span>
                            <span className="shrink-0 font-semibold text-on-surface-muted">
                              {m.role}
                            </span>
                          </li>
                        ))}
                    </ul>
                    <Pagination
                      page={memberPage}
                      limit={SUB_LIST_PAGE_SIZE}
                      total={orgDetailQuery.data.members.length}
                      onPageChange={setMemberPage}
                      className="mt-2 px-0"
                    />
                  </div>

                  <div>
                    <h3 className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
                      Pending Invites (
                      {orgDetailQuery.data.pendingInvites.length})
                    </h3>
                    {orgDetailQuery.data.pendingInvites.length === 0 ? (
                      <p className="mt-2 text-[12px] text-on-surface-muted">
                        None
                      </p>
                    ) : (
                      <ul className="mt-2 space-y-1.5 text-[12px]">
                        {orgDetailQuery.data.pendingInvites
                          .slice(
                            (invitePage - 1) * SUB_LIST_PAGE_SIZE,
                            invitePage * SUB_LIST_PAGE_SIZE,
                          )
                          .map((inv) => (
                            <li
                              key={inv.id}
                              className="flex items-center justify-between gap-2 rounded bg-surface-subtle px-2.5 py-1.5"
                            >
                              <span className="truncate font-mono text-on-surface">
                                {inv.email}
                              </span>
                              <span className="shrink-0 text-on-surface-muted">
                                {inv.role}
                              </span>
                            </li>
                          ))}
                      </ul>
                    )}
                    <Pagination
                      page={invitePage}
                      limit={SUB_LIST_PAGE_SIZE}
                      total={orgDetailQuery.data.pendingInvites.length}
                      onPageChange={setInvitePage}
                      className="mt-2 px-0"
                    />
                  </div>

                  <div>
                    <h3 className="text-[12px] font-semibold uppercase tracking-wide text-on-surface-muted">
                      Domains ({orgDetailQuery.data.domains.length})
                    </h3>
                    {orgDetailQuery.data.domains.length === 0 ? (
                      <p className="mt-2 text-[12px] text-on-surface-muted">
                        None
                      </p>
                    ) : (
                      <ul className="mt-2 space-y-1.5 text-[12px]">
                        {orgDetailQuery.data.domains
                          .slice(
                            (domainPage - 1) * SUB_LIST_PAGE_SIZE,
                            domainPage * SUB_LIST_PAGE_SIZE,
                          )
                          .map((d) => (
                            <li
                              key={d.id}
                              className="flex items-center justify-between gap-2 rounded bg-surface-subtle px-2.5 py-1.5"
                            >
                              <span className="truncate font-mono text-on-surface">
                                {d.name}
                              </span>
                              <span className="shrink-0 text-on-surface-muted">
                                {d.currentScore !== null
                                  ? `${d.currentScore}/100 (${d.currentGrade ?? '—'})`
                                  : d.verifiedAt
                                    ? 'Verified'
                                    : 'Unverified'}
                              </span>
                            </li>
                          ))}
                      </ul>
                    )}
                    <Pagination
                      page={domainPage}
                      limit={SUB_LIST_PAGE_SIZE}
                      total={orgDetailQuery.data.domains.length}
                      onPageChange={setDomainPage}
                      className="mt-2 px-0"
                    />
                  </div>
                </div>
              ) : null}
            </Card>
          )}

          <Card className="overflow-hidden p-0">
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
                    <th scope="col" className="px-6 py-3">
                      Organisation Name
                    </th>
                    <th scope="col" className="px-4 py-3 text-right">
                      Members
                    </th>
                    <th scope="col" className="px-4 py-3 text-right">
                      Domains
                    </th>
                    <th scope="col" className="px-4 py-3 text-right">
                      Scans
                    </th>
                    <th scope="col" className="px-4 py-3 text-right">
                      Created Date
                    </th>
                    <th scope="col" className="px-6 py-3 text-right">
                      Details
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-subtle text-[13px]">
                  {orgsQuery.isLoading ? (
                    <tr>
                      <td
                        colSpan={6}
                        className="px-6 py-10 text-center text-on-surface-muted"
                      >
                        Loading organisations...
                      </td>
                    </tr>
                  ) : orgs.length === 0 ? (
                    <tr>
                      <td
                        colSpan={6}
                        className="px-6 py-10 text-center text-on-surface-muted"
                      >
                        No organisations found.
                      </td>
                    </tr>
                  ) : (
                    orgs.map((o) => (
                      <tr key={o.id} className="hover:bg-surface-subtle">
                        <td className="whitespace-nowrap px-6 py-4 font-semibold text-on-surface">
                          {o.name}
                        </td>
                        <td className="whitespace-nowrap px-4 py-4 text-right font-mono text-[12px] tabular-nums text-on-surface">
                          {o.memberCount}
                          {(o.pendingInviteCount ?? 0) > 0 && (
                            <span className="ml-1.5 text-[11px] text-on-surface-muted">
                              (+{o.pendingInviteCount} pending)
                            </span>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-4 text-right font-mono text-[12px] tabular-nums text-on-surface">
                          {o.domainCount}
                        </td>
                        <td className="whitespace-nowrap px-4 py-4 text-right font-mono text-[12px] tabular-nums text-on-surface">
                          {o.scanCount}
                        </td>
                        <td className="whitespace-nowrap px-4 py-4 text-right tabular-nums text-on-surface-muted">
                          {new Date(o.createdAt).toLocaleDateString()}
                        </td>
                        <td className="whitespace-nowrap px-6 py-4 text-right">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setSelectedOrgId(o.id)}
                          >
                            Inspect
                          </Button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <Pagination
              page={orgPage}
              limit={20}
              total={totalOrgs}
              onPageChange={setOrgPage}
              isLoading={orgsQuery.isFetching}
            />
          </Card>
        </>
      )}

      {/* Tab 2: Global Scans Table */}
      {activeTab === 'scans' && (
        <>
          {scansQuery.error && (
            <div
              role="alert"
              className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] font-medium text-on-error-container"
            >
              {scansQuery.error instanceof Error
                ? scansQuery.error.message
                : 'Unable to load platform scans.'}
            </div>
          )}

          <Card className="overflow-hidden p-0">
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
                    <th scope="col" className="px-6 py-3">
                      Domain
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Status
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Score / Grade
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Scope
                    </th>
                    <th scope="col" className="px-6 py-3 text-right">
                      Timestamp
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-subtle text-[13px]">
                  {scansQuery.isLoading ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-6 py-10 text-center text-on-surface-muted"
                      >
                        Loading platform scans...
                      </td>
                    </tr>
                  ) : scans.length === 0 ? (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-6 py-10 text-center text-on-surface-muted"
                      >
                        No scans matched your filters.
                      </td>
                    </tr>
                  ) : (
                    scans.map((s) => (
                      <tr key={s.scanId} className="hover:bg-surface-subtle">
                        <td className="px-6 py-4">
                          <p className="font-mono font-semibold text-on-surface">
                            {s.domain}
                          </p>
                          {s.failureReason && (
                            <p className="mt-0.5 max-w-md truncate text-[11px] text-error">
                              {s.failureReason}
                            </p>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-4 py-4">
                          <StatusBadge status={s.status} />
                        </td>
                        <td className="whitespace-nowrap px-4 py-4 font-mono text-[12px] tabular-nums text-on-surface">
                          {s.scoreTotal !== null
                            ? `${s.scoreTotal}/100 (${s.grade ?? '—'})`
                            : '—'}
                        </td>
                        <td className="whitespace-nowrap px-4 py-4 text-on-surface-subtle">
                          {s.organisationName ?? 'Anonymous'}
                        </td>
                        <td className="whitespace-nowrap px-6 py-4 text-right tabular-nums text-on-surface-muted">
                          {new Date(s.createdAt).toLocaleString()}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <Pagination
              page={scanPage}
              limit={20}
              total={totalScans}
              onPageChange={setScanPage}
              isLoading={scansQuery.isFetching}
            />
          </Card>
        </>
      )}
    </>
  );
}

export default function AdminOrganisationsPage() {
  return (
    <AdminShell title="Organisations & Global Scans">
      {() => (
        <Suspense fallback={<Card className="p-8" />}>
          <OrganisationsAndScansContent />
        </Suspense>
      )}
    </AdminShell>
  );
}
