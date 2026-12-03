import { CheckCircle2, Lock, Radar, ShieldCheck, Wrench } from 'lucide-react';
import { PublicFooter } from '@/components/layout/public-footer';
import { PublicNavbar } from '@/components/layout/public-navbar';
import { Card } from '@/components/ui/card';
import { DomainScanForm } from '@/features/scanner/components/domain-scan-form';
import { DIAGNOSTIC_CHECKS } from '@/lib/constants/checks';

export default function LandingPage() {
  return (
    <div className="flex min-h-screen flex-col">
      <PublicNavbar />

      <main className="flex-1">
        {/* Hero & Domain Scanner */}
        <section className="border-b border-outline-subtle bg-surface-subtle px-4 py-16 sm:px-8 sm:py-20">
          <div className="mx-auto max-w-4xl text-center">
            <span className="inline-flex items-center gap-2 rounded-full border border-outline-subtle bg-surface px-3.5 py-1 text-[12px] font-semibold text-primary">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              <span>Read-Only DNS &amp; Email Security Diagnostics</span>
            </span>

            <h1 className="mt-5 text-[32px] font-bold leading-[40px] tracking-[-0.25px] text-on-surface sm:text-[48px] sm:leading-[56px] sm:tracking-[-0.5px]">
              Check Your Store&apos;s Email Security &amp; Deliverability in 15
              Seconds
            </h1>

            <p className="mx-auto mt-4 max-w-2xl text-[17px] leading-[26px] text-on-surface-subtle">
              No account required. Real-time SPF, DKIM, DMARC, MX, MTA-STS, and
              domain health diagnostics built for online sellers.
            </p>

            <div className="mt-8">
              <DomainScanForm />
            </div>
          </div>
        </section>

        {/* 3-Step Journey Strip */}
        <section
          id="how-it-works"
          className="mx-auto max-w-6xl scroll-mt-[65px] px-4 py-16 sm:px-8"
        >
          <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
            <Card variant="elevated">
              <div className="flex items-center gap-3">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary font-mono text-[13px] font-semibold text-on-primary">
                  1
                </span>
                <h2 className="text-[18px] font-semibold">1. SCAN</h2>
              </div>
              <p className="mt-3 text-[15px] text-on-surface-subtle">
                Real DNS &amp; policy checks across 12 critical email
                deliverability and domain security records.
              </p>
              <div className="mt-4 flex items-center gap-2 text-[13px] font-medium text-primary">
                <Radar className="h-4 w-4" aria-hidden="true" />
                <span>No login required</span>
              </div>
            </Card>

            <Card variant="elevated">
              <div className="flex items-center gap-3">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary font-mono text-[13px] font-semibold text-on-primary">
                  2
                </span>
                <h2 className="text-[18px] font-semibold">2. FIX</h2>
              </div>
              <p className="mt-3 text-[15px] text-on-surface-subtle">
                Plain-English recommendations and safe DNS guidance that never
                overwrites legitimate senders.
              </p>
              <div className="mt-4 flex items-center gap-2 text-[13px] font-medium text-primary">
                <Wrench className="h-4 w-4" aria-hidden="true" />
                <span>Zero automatic DNS edits</span>
              </div>
            </Card>

            <Card variant="elevated">
              <div className="flex items-center gap-3">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary font-mono text-[13px] font-semibold text-on-primary">
                  3
                </span>
                <h2 className="text-[18px] font-semibold">3. PROTECT</h2>
              </div>
              <p className="mt-3 text-[15px] text-on-surface-subtle">
                Re-verify fixes with real follow-up scans and track historical
                domain posture over time.
              </p>
              <div className="mt-4 flex items-center gap-2 text-[13px] font-medium text-primary">
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                <span>Evidence-backed scoring</span>
              </div>
            </Card>
          </div>
        </section>

        {/* 12 Checks Coverage Grid */}
        <section
          id="checks-covered"
          className="scroll-mt-[65px] border-t border-outline-subtle bg-surface-subtle px-4 py-16 sm:px-8"
        >
          <div className="mx-auto max-w-6xl">
            <div className="max-w-2xl">
              <h2 className="text-[28px] font-bold tracking-[-0.25px]">
                12 Essential Checks for Storefront Email &amp; Domain Health
              </h2>
              <p className="mt-2 text-[15px] text-on-surface-subtle">
                Every check reports real observed records and distinguishes
                failures from checks that could not be assessed.
              </p>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3">
              {DIAGNOSTIC_CHECKS.map((check) => (
                <Card key={check.checkType}>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h3 className="text-[17px] font-semibold text-on-surface">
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
                  <p className="mt-3 text-[14px] text-on-surface-subtle">
                    {check.description}
                  </p>
                </Card>
              ))}
            </div>

            <p className="mt-5 text-[13px] text-on-surface-muted">
              Every report also includes{' '}
              <strong className="font-medium text-on-surface-subtle">
                Domain Basics
              </strong>{' '}
              (web IPv4/IPv6 and nameserver hosting details) for quick context.
            </p>

            <div className="mt-10 flex items-center justify-center gap-2 text-[13px] text-on-surface-muted">
              <Lock className="h-4 w-4 text-primary" aria-hidden="true" />
              <span>
                Public scan reports are private to your capability token and
                expire automatically.
              </span>
            </div>
          </div>
        </section>
      </main>

      <PublicFooter />
    </div>
  );
}
