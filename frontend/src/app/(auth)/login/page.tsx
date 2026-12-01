'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { Info, Mail, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { PublicFooter } from '@/components/layout/public-footer';
import { PublicNavbar } from '@/components/layout/public-navbar';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';

const loginSchema = z.object({
  email: z.string().trim().email('Enter a valid work email address'),
});

type LoginValues = z.infer<typeof loginSchema>;

export default function MagicLinkLoginPage() {
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<LoginValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: '' },
  });

  const onSubmit = () => {
    // Authentication endpoints are implemented in Backend Phase 7.
  };

  return (
    <div className="flex min-h-screen flex-col">
      <PublicNavbar />

      <main className="flex flex-1 items-center justify-center bg-surface-subtle px-4 py-16">
        <Card variant="elevated" className="w-full max-w-md">
          <div className="text-center">
            <span className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl bg-primary-container text-primary">
              <ShieldCheck className="h-6 w-6" aria-hidden="true" />
            </span>
            <h1 className="mt-4 text-[24px] font-bold text-on-surface">
              Sign in to your Email Security Workspace
            </h1>
            <p className="mt-2 text-[14px] text-on-surface-subtle">
              We&apos;ll send a one-time magic link to your inbox — no password
              needed.
            </p>
          </div>

          <div className="mt-5 flex items-start gap-2.5 rounded-lg border border-primary/20 bg-primary-container p-3.5 text-[13px] text-on-primary-container">
            <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>
              Passwordless magic-link authentication endpoints are scheduled for{' '}
              <strong>Backend Phase 7</strong>. Anonymous domain scanning is
              live right now without an account.
            </span>
          </div>

          <form
            onSubmit={handleSubmit(onSubmit)}
            noValidate
            className="mt-6 space-y-4"
          >
            <label className="flex flex-col gap-1.5">
              <span className="text-[13px] font-semibold text-on-surface">
                Work Email Address
              </span>
              <div className="relative flex items-center">
                <Mail
                  className="pointer-events-none absolute left-3.5 h-4 w-4 text-on-surface-muted"
                  aria-hidden="true"
                />
                <input
                  type="email"
                  placeholder="founder@yourstore.com"
                  {...register('email')}
                  className="w-full rounded-lg border border-outline bg-surface py-2.5 pl-10 pr-4 text-[14px] text-on-surface placeholder:text-on-surface-muted focus:border-primary focus:outline-none focus:ring-2 focus:ring-primary/20"
                />
              </div>
              {errors.email && (
                <span className="text-[12px] font-medium text-error">
                  {errors.email.message}
                </span>
              )}
            </label>

            <Button type="submit" disabled className="w-full">
              Send Magic Link (Available in Phase 7)
            </Button>
          </form>

          <div className="mt-6 border-t border-outline-subtle pt-4 text-center text-[13px] text-on-surface-muted">
            Want to check a domain now?{' '}
            <Link href="/" className="font-semibold text-primary hover:underline">
              Run a free public scan
            </Link>
          </div>
        </Card>
      </main>

      <PublicFooter />
    </div>
  );
}
