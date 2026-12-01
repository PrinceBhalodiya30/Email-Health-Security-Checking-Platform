'use client';

import {
  History,
  LayoutDashboard,
  Radar,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { cn } from '@/lib/utils/cn';

const NAV_ITEMS = [
  { href: '/dashboard', label: 'Dashboard & History', icon: LayoutDashboard },
  {
    href: '/dashboard/fix-wizard/demo',
    label: 'Guided Fix Wizard',
    icon: Wrench,
  },
  { href: '/', label: 'Public Scanner', icon: Radar },
];

export function DashboardSidebar() {
  const pathname = usePathname();

  return (
    <aside className="w-full border-b border-outline-subtle bg-surface lg:w-64 lg:shrink-0 lg:border-b-0 lg:border-r">
      <div className="flex h-16 items-center gap-2.5 border-b border-outline-subtle px-5">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-on-primary">
          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
        </span>
        <span className="font-display text-[17px] font-bold">DomainPulse</span>
      </div>

      <div className="p-4">
        <div className="mb-4 rounded-lg border border-outline-subtle bg-surface-subtle px-3 py-2.5">
          <p className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
            Workspace
          </p>
          <p className="mt-0.5 text-[13px] font-semibold text-on-surface">
            Authentication Pending (Phase 7)
          </p>
        </div>

        <nav aria-label="Dashboard navigation" className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active =
              item.href === '/dashboard'
                ? pathname === '/dashboard'
                : pathname.startsWith(item.href) && item.href !== '/';
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  'flex items-center gap-2.5 rounded-lg px-3 py-2 text-[14px] font-medium transition-colors',
                  active
                    ? 'bg-primary-container text-on-primary-container'
                    : 'text-on-surface-subtle hover:bg-surface-muted hover:text-on-surface',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </Link>
            );
          })}

          <div className="pt-4">
            <p className="px-3 text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
              Upcoming Phases
            </p>
            <div className="mt-1 space-y-1 px-3 py-1.5 text-[13px] text-on-surface-muted">
              <div className="flex items-center gap-2">
                <History className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Monitoring &amp; DMARC RUA</span>
              </div>
            </div>
          </div>
        </nav>
      </div>
    </aside>
  );
}
