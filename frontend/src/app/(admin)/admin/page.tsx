'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { useState } from 'react';
import { AdminShell } from '@/components/layout/admin-shell';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { AuthUser } from '@/features/auth/use-auth';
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

interface AdminUserItem {
  id: string;
  email: string;
  name: string | null;
  companyName: string | null;
  role: 'USER' | 'ADMIN';
  emailVerifiedAt: string | null;
  lastLoginAt: string | null;
  createdAt: string;
  organisationCount: number;
}

function AdminOverviewContent({ user }: Readonly<{ user: AuthUser }>) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const overviewQuery = useQuery({
    queryKey: ['admin-overview'],
    queryFn: () => apiRequest<AdminOverview>('/admin/overview'),
  });

  const usersQuery = useQuery({
    queryKey: ['admin-users', search, page],
    queryFn: () =>
      apiRequest<{ items: AdminUserItem[]; total: number }>(
        `/admin/users?limit=20&page=${page}${search.trim() ? `&search=${encodeURIComponent(search.trim())}` : ''}`,
      ),
  });

  const roleMutation = useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: 'USER' | 'ADMIN' }) =>
      apiRequest(`/admin/users/${userId}/role`, {
        method: 'PATCH',
        body: { role },
      }),
    onSuccess: () => {
      setErrMsg(null);
      setStatusMsg('User platform role updated.');
      void queryClient.invalidateQueries({ queryKey: ['admin-users'] });
    },
    onError: (err: unknown) => {
      setStatusMsg(null);
      setErrMsg(
        err instanceof Error ? err.message : 'Unable to update user role.',
      );
    },
  });

  const ov = overviewQuery.data;
  const users = usersQuery.data?.items ?? [];
  const totalUsers = usersQuery.data?.total ?? 0;

  return (
    <>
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
            {ov?.totalUsers ?? '—'}
          </span>
          <span className="text-[13px] text-on-surface-muted">
            Registered accounts
          </span>
        </Card>

        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Organisations
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {ov?.totalOrganisations ?? '—'}
          </span>
          <span className="text-[13px] text-on-surface-muted">
            Active seller workspaces
          </span>
        </Card>

        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Total Scans
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {ov?.totalScans ?? '—'}
          </span>
          <span className="text-[13px] text-on-surface-muted">
            Public &amp; scheduled
          </span>
        </Card>

        <Card className="flex flex-col justify-between gap-2">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Verified Domains
          </span>
          <span className="font-display text-[32px] font-bold leading-10 tabular-nums text-on-surface">
            {ov?.verifiedDomains ?? '—'}
          </span>
          <span className="text-[13px] tabular-nums text-on-surface-muted">
            {ov?.activeMonitors ?? 0} active monitors ·{' '}
            {ov?.pendingAlerts ?? 0} pending alerts
          </span>
        </Card>
      </section>

      {errMsg && (
        <div
          role="alert"
          className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] font-medium text-on-error-container"
        >
          {errMsg}
        </div>
      )}
      {statusMsg && (
        <div className="rounded-lg border border-pass/30 bg-pass-container p-3 text-[13px] font-medium text-on-pass-container">
          {statusMsg}
        </div>
      )}

      {/* Search Bar */}
      <Card className="flex flex-wrap items-center justify-between gap-4 p-4">
        <div className="relative flex max-w-md flex-1 items-center">
          <Search
            className="pointer-events-none absolute left-3 h-4 w-4 text-on-surface-muted"
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search users by email or name"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search users by email or name..."
            className="w-full rounded-lg border border-outline bg-surface py-2 pl-9 pr-4 text-[13px] text-on-surface placeholder:text-on-surface-muted focus:border-primary focus:outline-none"
          />
        </div>
        <span className="text-[13px] tabular-nums text-on-surface-muted">
          Showing {users.length} of {totalUsers} user(s)
        </span>
      </Card>

      {/* Users Table */}
      <Card id="users-table" className="overflow-hidden p-0">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
                <th scope="col" className="px-6 py-3">
                  Email
                </th>
                <th scope="col" className="px-4 py-3">
                  Name
                </th>
                <th scope="col" className="px-4 py-3">
                  Platform Role
                </th>
                <th scope="col" className="px-4 py-3 text-right">
                  Organisations
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Last Login
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline-subtle text-[13px]">
              {users.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-6 py-10 text-center text-on-surface-muted"
                  >
                    No users matched your search.
                  </td>
                </tr>
              ) : (
                users.map((u) => (
                  <tr key={u.id} className="hover:bg-surface-subtle">
                    <td className="whitespace-nowrap px-6 py-4 font-mono text-[12px] text-on-surface">
                      {u.email}
                    </td>
                    <td className="whitespace-nowrap px-4 py-4 text-on-surface">
                      {u.name || '—'}
                    </td>
                    <td className="whitespace-nowrap px-4 py-4">
                      <select
                        aria-label={`Platform role for ${u.email}`}
                        value={u.role}
                        disabled={u.id === user.id || roleMutation.isPending}
                        onChange={(e) =>
                          roleMutation.mutate({
                            userId: u.id,
                            role: e.target.value as 'USER' | 'ADMIN',
                          })
                        }
                        className="rounded border border-outline bg-surface px-3 py-1.5 font-mono text-[12px] font-semibold text-on-surface disabled:opacity-60"
                      >
                        <option value="ADMIN">ADMIN</option>
                        <option value="USER">USER</option>
                      </select>
                    </td>
                    <td className="whitespace-nowrap px-4 py-4 text-right font-mono text-[12px] tabular-nums text-on-surface">
                      {u.organisationCount}
                    </td>
                    <td className="whitespace-nowrap px-6 py-4 text-right tabular-nums text-on-surface-muted">
                      {u.lastLoginAt
                        ? new Date(u.lastLoginAt).toLocaleString()
                        : 'Never'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {totalUsers > 20 && (
          <div className="flex items-center justify-between border-t border-outline-subtle px-6 py-3 text-[13px]">
            <span className="text-on-surface-muted">
              Page {page} of {Math.ceil(totalUsers / 20)}
            </span>
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={page * 20 >= totalUsers}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </Card>
    </>
  );
}

export default function AdminOverviewPage() {
  return (
    <AdminShell title="Admin Overview & Users Management">
      {({ user }) => <AdminOverviewContent user={user} />}
    </AdminShell>
  );
}
