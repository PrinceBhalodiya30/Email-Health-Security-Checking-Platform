'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { DashboardShell } from '@/components/layout/dashboard-shell';
import { StatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { apiRequest } from '@/lib/api/client';

interface AlertItem {
  id: string;
  type: string;
  severity: string;
  title: string;
  body: string;
  status: string;
  createdAt: string;
}

interface NotificationPreferences {
  emailEnabled: boolean;
  criticalAlerts: boolean;
  warningAlerts: boolean;
  dailySummary: boolean;
  weeklySummary: boolean;
}

interface DeliveryLogItem {
  id: string;
  subject: string;
  status: string;
  error: string | null;
  sentAt: string | null;
  createdAt: string;
}

function NotificationsContent({ activeOrgId }: Readonly<{ activeOrgId: string }>) {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<'alerts' | 'preferences' | 'logs'>('alerts');
  const [alertStatus, setAlertStatus] = useState('');
  const [alertPage, setAlertPage] = useState(1);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const alertParams = new URLSearchParams({
    limit: '20',
    page: String(alertPage),
  });
  if (alertStatus) {
    alertParams.set('status', alertStatus);
  }

  const alertsQuery = useQuery({
    queryKey: ['alerts', activeOrgId, alertStatus, alertPage],
    queryFn: () =>
      apiRequest<{ items: AlertItem[]; total?: number }>(
        `/organisations/${activeOrgId}/notifications/alerts?${alertParams.toString()}`,
      ),
  });

  const alertDetailQuery = useQuery({
    queryKey: ['alert-detail', activeOrgId, selectedAlertId],
    enabled: Boolean(selectedAlertId),
    queryFn: () =>
      apiRequest<AlertItem & { metadata?: Record<string, unknown> | null }>(
        `/organisations/${activeOrgId}/notifications/alerts/${selectedAlertId}`,
      ),
  });

  const prefsQuery = useQuery({
    queryKey: ['notification-prefs', activeOrgId],
    queryFn: () =>
      apiRequest<NotificationPreferences>(
        `/organisations/${activeOrgId}/notifications/preferences`,
      ),
  });

  const logsQuery = useQuery({
    queryKey: ['notification-logs', activeOrgId],
    queryFn: () =>
      apiRequest<DeliveryLogItem[]>(
        `/organisations/${activeOrgId}/notifications/delivery-logs`,
      ),
  });

  const suppressMutation = useMutation({
    mutationFn: (alertId: string) =>
      apiRequest(
        `/organisations/${activeOrgId}/notifications/alerts/${alertId}/suppress`,
        { method: 'POST' },
      ),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: ['alerts', activeOrgId] });
    },
    onError: (err: unknown) => {
      setActionError(
        err instanceof Error ? err.message : 'Unable to suppress alert.',
      );
    },
  });

  const updatePrefMutation = useMutation({
    mutationFn: (patch: Partial<NotificationPreferences>) =>
      apiRequest(
        `/organisations/${activeOrgId}/notifications/preferences`,
        { method: 'PATCH', body: patch },
      ),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({
        queryKey: ['notification-prefs', activeOrgId],
      });
    },
    onError: (err: unknown) => {
      setActionError(
        err instanceof Error
          ? err.message
          : 'Unable to update notification preferences.',
      );
    },
  });

  const alerts = alertsQuery.data?.items ?? [];
  const prefs = prefsQuery.data;
  const logs = logsQuery.data ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-[28px] font-bold text-on-surface">
          Alerts &amp; Notifications
        </h1>
        <p className="mt-1 text-[14px] text-on-surface-subtle">
          Security change alerts, email delivery logs, and notification
          preferences for your organisation.
        </p>
      </div>

      {(actionError ||
        alertsQuery.error ||
        prefsQuery.error ||
        logsQuery.error) && (
        <div
          role="alert"
          className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] font-medium text-on-error-container"
        >
          {actionError ??
            ((alertsQuery.error ?? prefsQuery.error ?? logsQuery.error) instanceof
            Error
              ? (alertsQuery.error ?? prefsQuery.error ?? logsQuery.error)
                  ?.message
              : 'Unable to load notifications data.')}
        </div>
      )}

      <div className="flex gap-2 border-b border-outline-subtle pb-2">
        {(
          [
            ['alerts', 'Alerts Feed'],
            ['preferences', 'Preferences'],
            ['logs', 'Email Delivery History'],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`rounded-lg px-3.5 py-2 text-[13px] font-semibold cursor-pointer ${
              tab === key
                ? 'bg-primary-container text-on-primary-container'
                : 'text-on-surface-subtle hover:bg-surface-muted'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'alerts' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <select
              aria-label="Filter alerts by status"
              value={alertStatus}
              onChange={(e) => {
                setAlertStatus(e.target.value);
                setAlertPage(1);
              }}
              className="rounded-lg border border-outline bg-surface px-3 py-1.5 text-[13px] text-on-surface"
            >
              <option value="">All Alert Statuses</option>
              <option value="PENDING">PENDING</option>
              <option value="SENT">SENT</option>
              <option value="SUPPRESSED">SUPPRESSED</option>
            </select>

            {(alertsQuery.data?.total ?? 0) > 20 && (
              <div className="flex items-center gap-2 text-[12px]">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={alertPage <= 1}
                  onClick={() => setAlertPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <span className="font-mono text-on-surface-muted">
                  Page {alertPage}
                </span>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={alertPage * 20 >= (alertsQuery.data?.total ?? 0)}
                  onClick={() => setAlertPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            )}
          </div>

          {alerts.length === 0 ? (
            <Card>
              <p className="text-[14px] text-on-surface-muted">
                No alerts recorded for this organisation yet.
              </p>
            </Card>
          ) : (
            alerts.map((a) => {
              const isSelected = selectedAlertId === a.id;
              return (
                <Card key={a.id} className="space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div>
                      <div className="flex items-center gap-2">
                        <StatusBadge
                          status={
                            a.severity === 'CRITICAL' || a.severity === 'HIGH'
                              ? 'FAIL'
                              : 'WARN'
                          }
                        />
                        <span className="font-mono text-[11px] font-semibold text-on-surface-muted">
                          {a.type} · {a.status}
                        </span>
                      </div>
                      <h3 className="mt-1.5 text-[15px] font-semibold text-on-surface">
                        {a.title}
                      </h3>
                      <p className="mt-0.5 text-[13px] text-on-surface-subtle">
                        {a.body}
                      </p>
                      <p className="mt-1 text-[11px] text-on-surface-muted">
                        {new Date(a.createdAt).toLocaleString()}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() =>
                          setSelectedAlertId(isSelected ? null : a.id)
                        }
                      >
                        {isSelected ? 'Hide Details' : 'Details'}
                      </Button>
                      {a.status !== 'SUPPRESSED' && (
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => suppressMutation.mutate(a.id)}
                        >
                          Acknowledge
                        </Button>
                      )}
                    </div>
                  </div>

                  {isSelected && (
                    <div className="rounded-lg border border-outline-subtle bg-surface-subtle p-3 text-[12px]">
                      {alertDetailQuery.isLoading ? (
                        <span className="text-on-surface-muted">
                          Loading alert details...
                        </span>
                      ) : alertDetailQuery.error ? (
                        <span className="text-error">
                          {alertDetailQuery.error instanceof Error
                            ? alertDetailQuery.error.message
                            : 'Unable to load alert details.'}
                        </span>
                      ) : alertDetailQuery.data ? (
                        <div className="space-y-2">
                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                            <div>
                              <span className="font-semibold text-on-surface-muted">
                                Severity:{' '}
                              </span>
                              <span className="font-mono text-on-surface">
                                {alertDetailQuery.data.severity}
                              </span>
                            </div>
                            <div>
                              <span className="font-semibold text-on-surface-muted">
                                Type:{' '}
                              </span>
                              <span className="font-mono text-on-surface">
                                {alertDetailQuery.data.type}
                              </span>
                            </div>
                            <div>
                              <span className="font-semibold text-on-surface-muted">
                                Status:{' '}
                              </span>
                              <span className="font-mono text-on-surface">
                                {alertDetailQuery.data.status}
                              </span>
                            </div>
                          </div>
                          {alertDetailQuery.data.metadata &&
                            Object.keys(alertDetailQuery.data.metadata).length >
                              0 && (
                              <details className="pt-1">
                                <summary className="cursor-pointer font-medium text-primary hover:underline">
                                  Technical details
                                </summary>
                                <pre className="mt-2 overflow-x-auto rounded border border-outline bg-surface p-2.5 font-mono text-on-surface-subtle">
                                  {JSON.stringify(
                                    alertDetailQuery.data.metadata,
                                    null,
                                    2,
                                  )}
                                </pre>
                              </details>
                            )}
                        </div>
                      ) : null}
                    </div>
                  )}
                </Card>
              );
            })
          )}
        </div>
      )}

      {tab === 'preferences' && (
        <Card className="space-y-4">
          <h2 className="text-[16px] font-semibold text-on-surface">
            Email Alert Preferences
          </h2>
          {prefsQuery.isLoading ? (
            <p className="text-[13px] text-on-surface-muted">
              Loading notification preferences...
            </p>
          ) : prefs ? (
            (
              [
                ['emailEnabled', 'Email Notifications Enabled'],
                ['criticalAlerts', 'Critical & High Security Alerts'],
                ['warningAlerts', 'Warning & Configuration Drift Alerts'],
                ['dailySummary', 'Daily Monitoring Summary'],
                ['weeklySummary', 'Weekly Posture Digest'],
              ] as const
            ).map(([field, label]) => (
              <label
                key={field}
                className="flex items-center justify-between rounded-lg border border-outline-subtle px-4 py-3 cursor-pointer"
              >
                <span className="text-[14px] font-medium text-on-surface">
                  {label}
                </span>
                <input
                  type="checkbox"
                  checked={prefs[field]}
                  onChange={(e) =>
                    updatePrefMutation.mutate({ [field]: e.target.checked })
                  }
                  className="h-4 w-4 accent-primary"
                />
              </label>
            ))
          ) : null}
        </Card>
      )}

      {tab === 'logs' && (
        <Card className="p-0 overflow-hidden">
          <table className="w-full text-left text-[13px]">
            <thead className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase text-on-surface-muted">
              <tr>
                <th className="px-5 py-3">Subject</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline-subtle">
              {logsQuery.isLoading ? (
                <tr>
                  <td
                    colSpan={3}
                    className="px-5 py-8 text-center text-on-surface-muted"
                  >
                    Loading delivery history...
                  </td>
                </tr>
              ) : logs.length === 0 ? (
                <tr>
                  <td
                    colSpan={3}
                    className="px-5 py-8 text-center text-on-surface-muted"
                  >
                    No email delivery attempts recorded yet.
                  </td>
                </tr>
              ) : (
                logs.map((l) => (
                  <tr key={l.id}>
                    <td className="px-5 py-3 text-on-surface">
                      {l.subject}
                      {l.error && (
                        <p className="text-[11px] text-error">{l.error}</p>
                      )}
                    </td>
                    <td className="px-5 py-3 font-mono">{l.status}</td>
                    <td className="px-5 py-3 text-on-surface-muted">
                      {new Date(l.sentAt ?? l.createdAt).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}

export default function NotificationsPage() {
  return (
    <DashboardShell>
      {({ activeOrgId }) => (
        <NotificationsContent activeOrgId={activeOrgId} />
      )}
    </DashboardShell>
  );
}
