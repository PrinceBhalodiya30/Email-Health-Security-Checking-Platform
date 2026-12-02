'use client';

import { Menu, ShieldCheck, X } from 'lucide-react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { useAuthSession } from '@/features/auth/use-auth';

export function PublicNavbar() {
  const pathname = usePathname();
  const { data: user } = useAuthSession();
  const [mobileOpen, setMobileOpen] = useState(false);
  const isLoginPage = pathname === '/login';

  return (
    <header className="sticky top-0 z-30 border-b border-outline-subtle bg-surface/95 backdrop-blur">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-8">
        <Link
          href="/"
          className="flex items-center gap-2.5 text-on-surface hover:opacity-90"
        >
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary text-on-primary">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </span>
          <span className="font-display text-[18px] font-bold tracking-tight">
            DomainPulse
          </span>
        </Link>

        <nav
          aria-label="Primary"
          className="hidden items-center gap-7 text-[14px] font-medium text-on-surface-subtle md:flex"
        >
          <Link href="/#how-it-works" className="hover:text-on-surface">
            How It Works
          </Link>
          <Link href="/#checks-covered" className="hover:text-on-surface">
            Checks Covered
          </Link>
        </nav>

        <div className="flex items-center gap-2.5">
          {user ? (
            <Link
              href={user.platformRole === 'ADMIN' ? '/admin' : '/dashboard'}
              className="hidden sm:inline-block"
            >
              <Button variant="primary" size="sm">
                {user.platformRole === 'ADMIN' ? 'Admin Console' : 'Dashboard'}
              </Button>
            </Link>
          ) : (
            !isLoginPage && (
              <Link href="/login" className="hidden sm:inline-block">
                <Button variant="secondary" size="sm">
                  Sign In
                </Button>
              </Link>
            )
          )}

          <button
            type="button"
            aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="flex h-9 w-9 items-center justify-center rounded-lg border border-outline-subtle text-on-surface md:hidden"
          >
            {mobileOpen ? (
              <X className="h-5 w-5" aria-hidden="true" />
            ) : (
              <Menu className="h-5 w-5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <nav
          aria-label="Mobile"
          className="space-y-2 border-t border-outline-subtle bg-surface px-4 py-3 text-[14px] font-medium md:hidden"
        >
          <Link
            href="/#how-it-works"
            onClick={() => setMobileOpen(false)}
            className="block rounded-lg px-3 py-2 text-on-surface-subtle hover:bg-surface-subtle"
          >
            How It Works
          </Link>
          <Link
            href="/#checks-covered"
            onClick={() => setMobileOpen(false)}
            className="block rounded-lg px-3 py-2 text-on-surface-subtle hover:bg-surface-subtle"
          >
            Checks Covered
          </Link>
          {user ? (
            <Link
              href="/dashboard"
              onClick={() => setMobileOpen(false)}
              className="block rounded-lg px-3 py-2 font-semibold text-primary hover:bg-surface-subtle"
            >
              Dashboard
            </Link>
          ) : (
            !isLoginPage && (
              <Link
                href="/login"
                onClick={() => setMobileOpen(false)}
                className="block rounded-lg px-3 py-2 font-semibold text-primary hover:bg-surface-subtle"
              >
                Sign In
              </Link>
            )
          )}
        </nav>
      )}
    </header>
  );
}
