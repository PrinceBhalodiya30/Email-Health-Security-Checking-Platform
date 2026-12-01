'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { AlertCircle, Globe, Radar, Zap } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { Button } from '@/components/ui/button';
import { DomainChip } from '@/components/ui/chip';
import { useCreatePublicScanMutation } from '@/features/scanner/hooks/use-public-scan';
import { ApiError } from '@/lib/api/client';
import { QUICK_TRY_DOMAINS } from '@/lib/constants/checks';
import {
  DomainScanFormValues,
  domainScanSchema,
} from '@/lib/validations/scan';

export function DomainScanForm() {
  const router = useRouter();
  const mutation = useCreatePublicScanMutation();

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors },
  } = useForm<DomainScanFormValues>({
    resolver: zodResolver(domainScanSchema),
    defaultValues: { domain: '' },
  });

  const onSubmit = async (values: DomainScanFormValues) => {
    try {
      const result = await mutation.mutateAsync({ domain: values.domain });
      router.push(`/scans/${result.scanId}`);
    } catch {
      // Error surfaced via mutation.error
    }
  };

  let apiError: string | null = null;
  if (mutation.error instanceof ApiError) {
    apiError = mutation.error.message;
  } else if (mutation.error) {
    apiError = 'Unable to start scan. Check that the backend API is running.';
  }

  return (
    <div className="mx-auto w-full max-w-3xl">
      <form
        onSubmit={handleSubmit(onSubmit)}
        noValidate
        className="rounded-2xl border border-outline-subtle bg-surface p-3 shadow-sm sm:p-4"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative flex flex-1 items-center">
            <Globe
              className="pointer-events-none absolute left-3.5 h-5 w-5 text-on-surface-muted"
              aria-hidden="true"
            />
            <input
              type="text"
              aria-label="Store domain"
              placeholder="yourdomain.com"
              inputMode="url"
              autoComplete="off"
              {...register('domain')}
              className="w-full rounded-lg border border-outline bg-surface py-3 pl-11 pr-4 font-mono text-[14px] font-medium text-on-surface placeholder:text-on-surface-muted focus:border-primary focus:outline-none focus:ring-2 focus:ring-primary/20"
            />
          </div>

          <Button
            type="submit"
            size="lg"
            disabled={mutation.isPending}
            className="w-full sm:w-auto"
          >
            <Radar className="h-5 w-5" aria-hidden="true" />
            <span>{mutation.isPending ? 'Scanning...' : 'Scan Domain'}</span>
          </Button>
        </div>

        {errors.domain && (
          <p
            role="alert"
            className="mt-2.5 flex items-center gap-1.5 text-[13px] font-medium text-error"
          >
            <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{errors.domain.message}</span>
          </p>
        )}

        {apiError && (
          <p
            role="alert"
            className="mt-2.5 flex items-center gap-1.5 text-[13px] font-medium text-error"
          >
            <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{apiError}</span>
          </p>
        )}
      </form>

      <div className="mt-4 flex flex-wrap items-center justify-center gap-2.5 text-[13px] text-on-surface-muted">
        <span>Try a real domain:</span>
        {QUICK_TRY_DOMAINS.map((domain) => (
          <DomainChip
            key={domain}
            onClick={() => {
              setValue('domain', domain, { shouldValidate: true });
            }}
          >
            <Zap className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
            <span>{domain}</span>
          </DomainChip>
        ))}
      </div>
    </div>
  );
}
