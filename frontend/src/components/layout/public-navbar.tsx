import Link from 'next/link';
import { ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';

export function PublicNavbar() {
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
          <Link href="/dashboard" className="hover:text-on-surface">
            Dashboard
          </Link>
        </nav>

        <div className="flex items-center gap-3">
          <Link href="/login">
            <Button variant="secondary" size="sm">
              Sign In
            </Button>
          </Link>
        </div>
      </div>
    </header>
  );
}
