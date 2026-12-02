'use client';

import { useQuery } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useState } from 'react';
import { AdminShell } from '@/components/layout/admin-shell';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { apiRequest } from '@/lib/api/client';

interface AdminOrgItem {
  id: string;
  name: string;
  createdAt: string;
  memberCount: number;
  domainCount: number;
  scanCount: number;
}

interface AdminScanItem {
  scanId: string;
  domain: string;
  status: string;
  scoreTotal: number | null;
  grade: string | null;
  isAnonymous: boolean;
  organisationName: string | null;
  createdAt: string;
}

function OrganisationsAndScansContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const activeTab = searchParams.get('tab') === 'scans' ? 'scans' : 'orgs';

  const [orgSearch, setOrgSearch] = useState('');
  const [orgPage, setOrgPage] = useState(1);
  const [scanPage, setScanPage] = useState(1);

  const orgsQuery = useQuery({
    queryKey: ['admin-orgs', orgSearch, orgPage],
    queryFn: () =>
      apiRequest<{ items: AdminOrgItem[]; total: number }>(
        `/admin/organisations?limit=20&page=${orgPage}${orgSearch.trim() ? `&search=${encodeURIComponent(orgSearch.trim())}` : ''}`,
      ),
  });

  const scansQuery = useQuery({
    queryKey: ['admin-scans', scanPage],
    queryFn: () =>
      apiRequest<{ items: AdminScanItem[]; total: number }>(
        `/admin/scans?limit=20&page=${scanPage}`,
      ),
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

        {activeTab === 'orgs' && (
          <div className="relative mb-2 flex items-center">
            <Search
              className="pointer-events-none absolute left-3 h-3.5 w-3.5 text-on-surface-muted"
              aria-hidden="true"
            />
            <input
              type="text"
              value={orgSearch}
              onChange={(e) => {
                setOrgSearch(e.target.value);
                setOrgPage(1);
              }}
              placeholder="Search organisations..."
              className="rounded-lg border border-outline bg-surface py-1.5 pl-8 pr-3 text-[13px] text-on-surface focus:border-primary focus:outline-none"
            />
          </div>
        )}
      </div>

      {/* Tab 1: Organisations Table */}
      {activeTab === 'orgs' && (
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
                  <th scope="col" className="px-6 py-3 text-right">
                    Created Date
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline-subtle text-[13px]">
                {orgs.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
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
                      </td>
                      <td className="whitespace-nowrap px-4 py-4 text-right font-mono text-[12px] tabular-nums text-on-surface">
                        {o.domainCount}
                      </td>
                      <td className="whitespace-nowrap px-4 py-4 text-right font-mono text-[12px] tabular-nums text-on-surface">
                        {o.scanCount}
                      </td>
                      <td className="whitespace-nowrap px-6 py-4 text-right tabular-nums text-on-surface-muted">
                        {new Date(o.createdAt).toLocaleDateString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {totalOrgs > 20 && (
            <div className="flex items-center justify-between border-t border-outline-subtle px-6 py-3 text-[13px]">
              <span className="text-on-surface-muted">
                Page {orgPage} of {Math.ceil(totalOrgs / 20)}
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={orgPage <= 1}
                  onClick={() => setOrgPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={orgPage * 20 >= totalOrgs}
                  onClick={() => setOrgPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      {/* Tab 2: Global Scans Table */}
      {activeTab === 'scans' && (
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
                {scans.length === 0 ? (
                  <tr>
                    <td
                      colSpan={5}
                      className="px-6 py-10 text-center text-on-surface-muted"
                    >
                      No scans recorded yet.
                    </td>
                  </tr>
                ) : (
                  scans.map((s) => (
                    <tr key={s.scanId} className="hover:bg-surface-subtle">
                      <td className="whitespace-nowrap px-6 py-4 font-mono font-semibold text-on-surface">
                        {s.domain}
                      </td>
                      <td className="whitespace-nowrap px-4 py-4">
                        <StatusBadge
                          status={
                            s.status === 'COMPLETE'
                              ? 'PASS'
                              : s.status === 'PARTIAL'
                                ? 'WARN'
                                : 'FAIL'
                          }
                        />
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

          {totalScans > 20 && (
            <div className="flex items-center justify-between border-t border-outline-subtle px-6 py-3 text-[13px]">
              <span className="text-on-surface-muted">
                Page {scanPage} of {Math.ceil(totalScans / 20)}
              </span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={scanPage <= 1}
                  onClick={() => setScanPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={scanPage * 20 >= totalScans}
                  onClick={() => setScanPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </Card>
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
