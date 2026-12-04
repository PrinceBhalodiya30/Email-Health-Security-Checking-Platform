'use client';

import { useState } from 'react';
import { Card } from '@/components/ui/card';
import { DIAGNOSTIC_CHECKS } from '@/lib/constants/checks';

type CheckFilter = 'ALL' | 'DELIVERY' | 'SECURITY';

export function ChecksCoverageGrid() {
  const [filter, setFilter] = useState<CheckFilter>('ALL');

  const deliveryCount = DIAGNOSTIC_CHECKS.filter(
    (c) => c.category === 'DELIVERY',
  ).length;
  const securityCount = DIAGNOSTIC_CHECKS.filter(
    (c) => c.category === 'SECURITY',
  ).length;

  const visibleChecks =
    filter === 'ALL'
      ? DIAGNOSTIC_CHECKS
      : DIAGNOSTIC_CHECKS.filter((c) => c.category === filter);

  const tabs: Array<{ id: CheckFilter; label: string }> = [
    { id: 'ALL', label: `All (${DIAGNOSTIC_CHECKS.length})` },
    { id: 'DELIVERY', label: `Delivery (${deliveryCount})` },
    { id: 'SECURITY', label: `Security (${securityCount})` },
  ];

  return (
    <div className="flex flex-col gap-6">
      <div
        role="tablist"
        aria-label="Filter checks by category"
        className="inline-flex self-start rounded-full border border-outline-subtle bg-surface-muted p-0.5"
      >
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={filter === tab.id}
            onClick={() => setFilter(tab.id)}
            className={`cursor-pointer rounded-full px-3.5 py-1.5 text-[12px] font-semibold transition-colors ${
              filter === tab.id
                ? 'bg-surface text-on-surface shadow-sm'
                : 'text-on-surface-muted hover:text-on-surface'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3">
        {visibleChecks.map((check) => (
          <Card key={check.checkType} className="flex h-full flex-col gap-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-[16px] font-semibold text-on-surface">
                  {check.label}
                </h3>
                <p className="font-mono text-[12px] text-on-surface-muted">
                  {check.recordHint}
                </p>
              </div>
              <span className="rounded-full bg-surface-muted px-2.5 py-0.5 text-[11px] font-semibold uppercase text-on-surface-muted">
                {check.category}
              </span>
            </div>
            <p className="text-[14px] text-on-surface-subtle">
              {check.description}
            </p>
          </Card>
        ))}
      </div>
    </div>
  );
}
