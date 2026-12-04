'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileUp, Info } from 'lucide-react';
import { useState } from 'react';
import { DashboardShell } from '@/components/layout/dashboard-shell';
import { StatusBadge } from '@/components/ui/badge';
import { Card } from '@/components/ui/card';
import { Pagination, PaginatedResponse } from '@/components/ui/pagination';
import { apiRequest } from '@/lib/api/client';

interface ManagedDomain {
  id: string;
  name: string;
  isVerified: boolean;
}

interface DmarcSummary {
  domain: string;
  reportCount: number;
  totalMessages: number;
  alignedMessages: number;
  failedMessages: number;
  alignmentRatePercent: number | null;
  dispositions: { NONE: number; QUARANTINE: number; REJECT: number };
  sources: PaginatedResponse<{
    sourceIp: string;
    count: number;
    unalignedCount: number;
    requiresInvestigation: boolean;
  }>;
  limitation: string;
}

function DmarcReportsContent({ activeOrgId }: Readonly<{ activeOrgId: string }>) {
  const queryClient = useQueryClient();
  const [selectedDomainId, setSelectedDomainId] = useState<string>('');
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);
  const [uploadErr, setUploadErr] = useState<string | null>(null);
  const [sourcePage, setSourcePage] = useState(1);

  const domainsQuery = useQuery({
    queryKey: ['domains', activeOrgId],
    queryFn: () =>
      apiRequest<PaginatedResponse<ManagedDomain>>(
        `/organisations/${activeOrgId}/domains?page=1&limit=100`,
      ),
  });

  const verifiedDomains = (domainsQuery.data?.items ?? []).filter(
    (d) => d.isVerified,
  );
  const hasSelectedInOrg = verifiedDomains.some(
    (d) => d.id === selectedDomainId,
  );
  const effectiveDomainId = hasSelectedInOrg
    ? selectedDomainId
    : (verifiedDomains[0]?.id ?? '');

  const summaryQuery = useQuery({
    queryKey: ['dmarc-summary', activeOrgId, effectiveDomainId, sourcePage],
    enabled: Boolean(effectiveDomainId),
    queryFn: () =>
      apiRequest<DmarcSummary>(
        `/organisations/${activeOrgId}/domains/${effectiveDomainId}/dmarc/summary?page=${sourcePage}&limit=20`,
      ),
  });

  const ingestMutation = useMutation({
    mutationFn: async (file: File) => {
      const maxBytes = 5 * 1024 * 1024;
      if (file.size > maxBytes) {
        throw new Error('DMARC report file exceeds the 5 MB upload limit.');
      }

      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      const chunkSize = 0x8000;
      const chunks: string[] = [];
      for (let i = 0; i < bytes.length; i += chunkSize) {
        chunks.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
      }
      const contentBase64 = btoa(chunks.join(''));
      const isGzip = file.name.toLowerCase().endsWith('.gz');

      return apiRequest<{ reportId: string; recordCount: number }>(
        `/organisations/${activeOrgId}/domains/${effectiveDomainId}/dmarc/ingest`,
        {
          method: 'POST',
          body: { contentBase64, isGzip },
        },
      );
    },
    onSuccess: (res) => {
      setUploadErr(null);
      setUploadMsg(
        `Ingested report ${res.reportId} (${res.recordCount} messages).`,
      );
      void queryClient.invalidateQueries({
        queryKey: ['dmarc-summary', activeOrgId, effectiveDomainId],
      });
    },
    onError: (err: unknown) => {
      setUploadMsg(null);
      setUploadErr(
        err instanceof Error ? err.message : 'Failed to ingest DMARC report.',
      );
    },
  });

  const summary = summaryQuery.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-[28px] font-bold text-on-surface">
            DMARC Aggregate Reports
          </h1>
          <p className="mt-1 text-[14px] text-on-surface-subtle">
            Upload <code className="font-mono text-[13px]">.xml</code> or{' '}
            <code className="font-mono text-[13px]">.xml.gz</code> DMARC
            aggregate reports for verified domains to monitor sender alignment.
          </p>
        </div>

        {verifiedDomains.length > 0 && (
          <select
            aria-label="Select verified domain"
            value={effectiveDomainId}
            onChange={(e) => setSelectedDomainId(e.target.value)}
            className="rounded-lg border border-outline bg-surface px-3 py-2 font-mono text-[13px] font-semibold text-on-surface"
          >
            {verifiedDomains.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </select>
        )}
      </div>

      {domainsQuery.error && (
        <div
          role="alert"
          className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] text-on-error-container"
        >
          {domainsQuery.error instanceof Error
            ? domainsQuery.error.message
            : 'Unable to load domains.'}
        </div>
      )}

      {domainsQuery.isLoading ? (
        <Card>
          <p className="text-[14px] text-on-surface-muted">
            Loading verified domains...
          </p>
        </Card>
      ) : verifiedDomains.length === 0 ? (
        <Card>
          <p className="text-[14px] text-on-surface-subtle">
            No DNS-verified domains yet. Verify a domain under{' '}
            <strong>Managed Domains</strong> before ingesting DMARC aggregate
            reports.
          </p>
        </Card>
      ) : (
        <>
          <div className="flex items-start gap-2.5 rounded-xl border border-outline-subtle bg-surface-subtle p-4 text-[13px] text-on-surface-subtle">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <div>
              <p className="font-semibold text-on-surface">
                How to receive DMARC aggregate reports
              </p>
              <p className="mt-0.5">
                Add{' '}
                <code className="font-mono text-[12px]">
                  rua=mailto:dmarc@yourdomain.com
                </code>{' '}
                to your <code className="font-mono text-[12px]">_dmarc</code>{' '}
                DNS TXT record. Inbox providers like Gmail and Microsoft send
                daily <code className="font-mono text-[12px]">.xml.gz</code>{' '}
                reports there, which you can upload below.
              </p>
            </div>
          </div>

          <Card>
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-2.5">
                <FileUp className="h-5 w-5 text-primary" aria-hidden="true" />
                <div>
                  <h2 className="text-[16px] font-semibold text-on-surface">
                    Upload DMARC Aggregate Report (.xml / .xml.gz)
                  </h2>
                  <p className="text-[12px] text-on-surface-muted">
                    DTDs, external entities, and decompression bombs are blocked
                    automatically.
                  </p>
                </div>
              </div>
              <label className="cursor-pointer">
                <input
                  type="file"
                  accept=".xml,.gz,.xml.gz"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) {
                      ingestMutation.mutate(file);
                    }
                    e.target.value = '';
                  }}
                />
                <span className="inline-flex items-center rounded-lg bg-primary px-4 py-2 text-[13px] font-semibold text-on-primary hover:bg-primary/90">
                  {ingestMutation.isPending
                    ? 'Uploading...'
                    : 'Choose Report File'}
                </span>
              </label>
            </div>

            {uploadErr && (
              <div className="mt-3 rounded-lg border border-error/30 bg-error-container p-3 text-[13px] text-on-error-container">
                {uploadErr}
              </div>
            )}
            {uploadMsg && (
              <div className="mt-3 rounded-lg border border-pass/30 bg-pass-container p-3 text-[13px] text-on-pass-container">
                {uploadMsg}
              </div>
            )}
          </Card>

          {summaryQuery.isLoading ? (
            <Card>
              <p className="text-[13px] text-on-surface-muted">
                Loading DMARC summary...
              </p>
            </Card>
          ) : summaryQuery.error ? (
            <div
              role="alert"
              className="rounded-lg border border-error/30 bg-error-container p-3 text-[13px] text-on-error-container"
            >
              {summaryQuery.error instanceof Error
                ? summaryQuery.error.message
                : 'Unable to load DMARC summary.'}
            </div>
          ) : summary ? (
            <>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Card>
                  <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                    Reports Ingested
                  </p>
                  <p className="mt-2 text-[28px] font-bold text-on-surface">
                    {summary.reportCount}
                  </p>
                </Card>
                <Card>
                  <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                    Total Messages
                  </p>
                  <p className="mt-2 text-[28px] font-bold text-on-surface">
                    {summary.totalMessages}
                  </p>
                </Card>
                <Card>
                  <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                    Alignment Rate
                  </p>
                  <p className="mt-2 text-[28px] font-bold text-on-surface">
                    {summary.alignmentRatePercent !== null
                      ? `${summary.alignmentRatePercent}%`
                      : '—'}
                  </p>
                </Card>
                <Card>
                  <p className="text-[12px] font-semibold uppercase text-on-surface-muted">
                    Dispositions
                  </p>
                  <p className="mt-2 font-mono text-[13px] text-on-surface">
                    None: {summary.dispositions.NONE} · Quar:{' '}
                    {summary.dispositions.QUARANTINE} · Rej:{' '}
                    {summary.dispositions.REJECT}
                  </p>
                </Card>
              </div>

              <Card className="p-0 overflow-hidden">
                <div className="border-b border-outline-subtle px-5 py-4">
                  <h2 className="text-[16px] font-semibold text-on-surface">
                    Sending Source IPs
                  </h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[13px]">
                    <thead className="border-b border-outline-subtle bg-surface-subtle text-[11px] font-semibold uppercase text-on-surface-muted">
                      <tr>
                        <th className="px-5 py-3">Source IP</th>
                        <th className="px-5 py-3">Messages</th>
                        <th className="px-5 py-3">Unaligned</th>
                        <th className="px-5 py-3">Signal</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-outline-subtle">
                      {summary.sources.items.length === 0 ? (
                        <tr>
                          <td
                            colSpan={4}
                            className="px-5 py-8 text-center text-on-surface-muted"
                          >
                            No DMARC report records ingested for this domain
                            yet.
                          </td>
                        </tr>
                      ) : (
                        summary.sources.items.map((src) => (
                          <tr key={src.sourceIp}>
                            <td className="px-5 py-3 font-mono font-semibold text-on-surface">
                              {src.sourceIp}
                            </td>
                            <td className="px-5 py-3 font-mono">{src.count}</td>
                            <td className="px-5 py-3 font-mono">
                              {src.unalignedCount}
                            </td>
                            <td className="px-5 py-3">
                              <StatusBadge
                                status={
                                  src.requiresInvestigation ? 'WARN' : 'PASS'
                                }
                              />
                              <span className="ml-2 text-[12px] text-on-surface-subtle">
                                {src.requiresInvestigation
                                  ? 'Needs Investigation'
                                  : 'Aligned'}
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                <Pagination
                  page={sourcePage}
                  limit={summary.sources.limit}
                  total={summary.sources.total}
                  onPageChange={setSourcePage}
                  isLoading={summaryQuery.isFetching}
                />
              </Card>

              <div className="flex items-start gap-2.5 rounded-xl border border-outline-subtle bg-surface p-4 text-[12px] text-on-surface-muted">
                <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{summary.limitation}</span>
              </div>
            </>
          ) : null}
        </>
      )}
    </div>
  );
}

export default function DmarcReportsPage() {
  return (
    <DashboardShell>
      {({ activeOrgId }) => <DmarcReportsContent activeOrgId={activeOrgId} />}
    </DashboardShell>
  );
}
