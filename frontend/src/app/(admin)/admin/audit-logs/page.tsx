'use client';

import { useQuery } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { AdminShell } from '@/components/layout/admin-shell';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { apiRequest } from '@/lib/api/client';

interface AdminAuditItem {
  id: string;
  action: string;
  entityType: string;
  entityId: string | null;
  organisationId: string | null;
  actorEmail: string | null;
  createdAt: string;
}

function AuditLogsContent() {
  const [page, setPage] = useState(1);
  const [actorSearch, setActorSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [entityFilter, setEntityFilter] = useState('ALL');

  const auditQuery = useQuery({
    queryKey: ['admin-audit', page],
    queryFn: () =>
      apiRequest<{ items: AdminAuditItem[]; total: number }>(
        `/admin/audit-logs?limit=25&page=${page}`,
      ),
  });

  const items = useMemo(() => auditQuery.data?.items ?? [], [auditQuery.data]);
  const total = auditQuery.data?.total ?? 0;

  const uniqueActions = useMemo(
    () => Array.from(new Set(items.map((i) => i.action))).sort(),
    [items],
  );
  const uniqueEntities = useMemo(
    () => Array.from(new Set(items.map((i) => i.entityType))).sort(),
    [items],
  );

  const filtered = useMemo(() => {
    const q = actorSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (q && !(item.actorEmail ?? 'system').toLowerCase().includes(q)) {
        return false;
      }
      if (actionFilter !== 'ALL' && item.action !== actionFilter) {
        return false;
      }
      if (entityFilter !== 'ALL' && item.entityType !== entityFilter) {
        return false;
      }
      return true;
    });
  }, [items, actorSearch, actionFilter, entityFilter]);

  return (
    <>
      {/* Filter Controls */}
      <Card className="grid grid-cols-1 items-center gap-3 p-4 sm:grid-cols-3">
        <div className="relative flex items-center">
          <Search
            className="pointer-events-none absolute left-3 h-4 w-4 text-on-surface-muted"
            aria-hidden="true"
          />
          <input
            type="text"
            aria-label="Search actor email"
            value={actorSearch}
            onChange={(e) => setActorSearch(e.target.value)}
            placeholder="Search actor email..."
            className="w-full rounded-lg border border-outline bg-surface py-2 pl-9 pr-3 font-mono text-[12px] text-on-surface placeholder:text-on-surface-muted focus:border-primary focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by action"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="w-full rounded-lg border border-outline bg-surface px-3 py-2 text-[13px] text-on-surface"
        >
          <option value="ALL">All Actions</option>
          {uniqueActions.map((act) => (
            <option key={act} value={act}>
              {act}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by entity type"
          value={entityFilter}
          onChange={(e) => setEntityFilter(e.target.value)}
          className="w-full rounded-lg border border-outline bg-surface px-3 py-2 text-[13px] text-on-surface"
        >
          <option value="ALL">All Entity Types</option>
          {uniqueEntities.map((ent) => (
            <option key={ent} value={ent}>
              {ent}
            </option>
          ))}
        </select>
      </Card>

      {/* Security Audit Table */}
      <Card className="overflow-hidden p-0">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
                <th scope="col" className="px-6 py-3">
                  Action
                </th>
                <th scope="col" className="px-4 py-3">
                  Entity Type
                </th>
                <th scope="col" className="px-4 py-3">
                  Actor Email
                </th>
                <th scope="col" className="px-6 py-3 text-right">
                  Timestamp
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline-subtle text-[13px]">
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={4}
                    className="px-6 py-10 text-center text-on-surface-muted"
                  >
                    No audit events match your filters.
                  </td>
                </tr>
              ) : (
                filtered.map((a) => (
                  <tr key={a.id} className="hover:bg-surface-subtle">
                    <td className="whitespace-nowrap px-6 py-4">
                      <span className="inline-flex rounded bg-surface-muted px-2.5 py-1 font-mono text-[12px] font-semibold text-on-surface">
                        {a.action}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-4 font-mono text-[12px] text-on-surface-subtle">
                      {a.entityType}
                    </td>
                    <td className="whitespace-nowrap px-4 py-4 font-mono text-[12px] text-on-surface">
                      {a.actorEmail ?? 'System'}
                    </td>
                    <td className="whitespace-nowrap px-6 py-4 text-right tabular-nums text-on-surface-muted">
                      {new Date(a.createdAt).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {total > 25 && (
          <div className="flex items-center justify-between border-t border-outline-subtle px-6 py-3 text-[13px]">
            <span className="text-on-surface-muted">
              Page {page} of {Math.ceil(total / 25)} ({total} total events)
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
                disabled={page * 25 >= total}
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

export default function AdminAuditLogsPage() {
  return (
    <AdminShell title="Platform Audit Logs">
      {() => <AuditLogsContent />}
    </AdminShell>
  );
}
