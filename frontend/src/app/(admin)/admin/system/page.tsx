'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, RefreshCw, Send } from 'lucide-react';
import { useState } from 'react';
import { AdminShell } from '@/components/layout/admin-shell';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { apiRequest } from '@/lib/api/client';

function AdminSystemContent() {
  const queryClient = useQueryClient();
  const [pingMsg, setPingMsg] = useState<string | null>(null);
  const [pingErr, setPingErr] = useState<string | null>(null);

  const healthQuery = useQuery({
    queryKey: ['admin-queue-health'],
    queryFn: () => apiRequest<Record<string, unknown>>('/diagnostics/queue-health'),
  });

  const pingMutation = useMutation({
    mutationFn: () =>
      apiRequest<Record<string, unknown>>('/diagnostics/ping', {
        method: 'POST',
        body: { message: 'admin-console-health-ping' },
      }),
    onSuccess: (res) => {
      setPingErr(null);
      setPingMsg(`Diagnostics job queued: ${JSON.stringify(res)}`);
      void queryClient.invalidateQueries({ queryKey: ['admin-queue-health'] });
    },
    onError: (err: unknown) => {
      setPingMsg(null);
      setPingErr(
        err instanceof Error ? err.message : 'Unable to enqueue ping job.',
      );
    },
  });

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-on-surface-subtle">
          <Activity className="h-4 w-4 text-primary" aria-hidden="true" />
          <span className="text-[14px]">
            Inspect live BullMQ worker queue counts and test background job
            execution.
          </span>
        </div>
        <div className="flex items-center gap-2.5">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void healthQuery.refetch()}
            disabled={healthQuery.isFetching}
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Refresh</span>
          </Button>
          <Button
            size="sm"
            onClick={() => pingMutation.mutate()}
            disabled={pingMutation.isPending}
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
            <span>
              {pingMutation.isPending ? 'Sending...' : 'Send Worker Ping'}
            </span>
          </Button>
        </div>
      </div>

      {pingErr && (
        <div
          role="alert"
          className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] font-medium text-on-error-container"
        >
          {pingErr}
        </div>
      )}
      {pingMsg && (
        <div className="rounded-lg border border-pass/30 bg-pass-container p-3 font-mono text-[12px] text-on-pass-container">
          {pingMsg}
        </div>
      )}

      <Card>
        <h2 className="text-[16px] font-semibold text-on-surface">
          BullMQ Queue Snapshot
        </h2>
        {healthQuery.isLoading ? (
          <p className="mt-3 text-[13px] text-on-surface-muted">
            Loading queue health...
          </p>
        ) : healthQuery.error ? (
          <p className="mt-3 text-[13px] text-error">
            {healthQuery.error instanceof Error
              ? healthQuery.error.message
              : 'Unable to load queue health.'}
          </p>
        ) : (
          <pre className="mt-3 overflow-x-auto rounded-lg border border-outline-subtle bg-surface-subtle p-4 font-mono text-[12px] text-on-surface">
            {JSON.stringify(healthQuery.data, null, 2)}
          </pre>
        )}
      </Card>
    </>
  );
}

export default function AdminSystemPage() {
  return (
    <AdminShell title="System & Queue Health">
      {() => <AdminSystemContent />}
    </AdminShell>
  );
}
