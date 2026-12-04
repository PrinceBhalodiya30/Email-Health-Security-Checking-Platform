import {
  BellRing,
  CheckCircle2,
  EyeOff,
  Lock,
  MailCheck,
  Server,
  ShieldAlert,
  Store,
} from 'lucide-react';
import Link from 'next/link';
import { PublicFooter } from '@/components/layout/public-footer';
import { PublicNavbar } from '@/components/layout/public-navbar';
import { getButtonClassName } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { ChecksCoverageGrid } from '@/features/marketing/components/checks-coverage-grid';
import { LandingFaq } from '@/features/marketing/components/landing-faq';
import { DomainScanForm } from '@/features/scanner/components/domain-scan-form';

const SUPPORTED_PLATFORMS = [
  'Shopify',
  'WooCommerce',
  'Klaviyo',
  'Mailchimp',
  'Google Workspace',
  'Microsoft 365',
  'Cloudflare',
  'GoDaddy',
  '123 Reg',
];

export default function LandingPage() {
  return (
    <div className="flex min-h-screen flex-col bg-surface text-on-surface">
      <PublicNavbar />

      <main className="flex-1">
        {/* 1. Hero & Domain Scanner */}
        <section
          id="hero-scanner"
          className="scroll-mt-[65px] bg-surface-subtle px-4 py-16 sm:px-8"
        >
          <div className="mx-auto flex max-w-4xl flex-col items-center gap-6 text-center">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-primary-container px-3 py-1 text-[12px] font-semibold text-on-primary-container">
              Read-Only DNS &amp; Email Security Diagnostics
            </span>

            <h1 className="max-w-3xl text-[32px] font-bold leading-[40px] tracking-[-0.25px] text-on-surface sm:text-[48px] sm:leading-[56px] sm:tracking-[-0.5px]">
              Check Your Store&apos;s Email Security &amp; Deliverability in 15
              Seconds
            </h1>

            <p className="max-w-2xl text-[17px] leading-[26px] text-on-surface-subtle">
              No account required. Real-time SPF, DKIM, DMARC, MX, and domain
              health diagnostics built for online sellers.
            </p>

            <div className="w-full">
              <DomainScanForm />
            </div>

            <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2 pt-1 text-[13px] text-on-surface-muted">
              <span className="inline-flex items-center gap-1.5">
                <Server className="h-4 w-4 text-pass" aria-hidden="true" />
                Read-only DNS
              </span>
              <span className="inline-flex items-center gap-1.5">
                <EyeOff className="h-4 w-4 text-pass" aria-hidden="true" />
                Zero email content read
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-4 w-4 text-pass" aria-hidden="true" />
                Private token-protected report
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Store className="h-4 w-4 text-pass" aria-hidden="true" />
                Free UK seller check
              </span>
            </div>
          </div>
        </section>

        {/* 2. Supported Platforms Strip */}
        <section
          aria-label="Supported platforms"
          className="border-y border-outline-subtle bg-surface px-4 py-8 sm:px-8"
        >
          <div className="mx-auto flex max-w-6xl flex-col items-center gap-4 text-center">
            <p className="text-[13px] text-on-surface-muted">
              Works with your storefront, email platform &amp; DNS host
            </p>
            <div className="flex flex-wrap items-center justify-center gap-2.5">
              {SUPPORTED_PLATFORMS.map((platform) => (
                <span
                  key={platform}
                  className="rounded-full border border-outline-subtle bg-surface-subtle px-3 py-1 text-[12px] font-semibold text-on-surface-subtle"
                >
                  {platform}
                </span>
              ))}
            </div>
          </div>
        </section>

        {/* 3. Interactive Sample Report Preview */}
        <section
          aria-label="Sample report preview"
          className="bg-surface-subtle px-4 py-16 sm:px-8"
        >
          <div className="mx-auto grid max-w-6xl grid-cols-1 items-center gap-10 lg:grid-cols-12">
            <div className="flex flex-col gap-5 lg:col-span-5">
              <div className="flex flex-col gap-2">
                <span className="text-[12px] font-semibold uppercase tracking-wide text-primary">
                  What you get
                </span>
                <h2 className="text-[28px] font-bold leading-[36px] tracking-[-0.25px] text-on-surface sm:text-[32px] sm:leading-[40px]">
                  Plain-English Answers, Not Raw DNS Jargon
                </h2>
              </div>

              <ul className="flex flex-col gap-3 text-[15px] text-on-surface-subtle">
                <li className="flex items-start gap-2.5">
                  <CheckCircle2
                    className="mt-0.5 h-5 w-5 shrink-0 text-pass"
                    aria-hidden="true"
                  />
                  <span>
                    Plain-English verdict at the top (&ldquo;2 urgent things to
                    fix first&rdquo;)
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <CheckCircle2
                    className="mt-0.5 h-5 w-5 shrink-0 text-pass"
                    aria-hidden="true"
                  />
                  <span>
                    Exact copy-paste DNS records + step-by-step guide for your
                    DNS host
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <CheckCircle2
                    className="mt-0.5 h-5 w-5 shrink-0 text-pass"
                    aria-hidden="true"
                  />
                  <span>
                    Realistic &ldquo;What a scammer could send&rdquo; preview
                    when spoofing is possible
                  </span>
                </li>
              </ul>

              <div>
                <a
                  href="#hero-scanner"
                  className={getButtonClassName('secondary', 'sm')}
                >
                  Run a live scan above →
                </a>
              </div>
            </div>

            <div className="flex flex-col gap-5 rounded-xl border border-outline-subtle bg-surface p-6 shadow-sm lg:col-span-7">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-outline-subtle pb-4">
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-[18px] font-semibold text-on-surface">
                    next.co.uk
                  </span>
                  <span className="rounded-full bg-pass-container px-2.5 py-0.5 text-[11px] font-semibold uppercase text-on-pass-container">
                    Complete
                  </span>
                </div>
                <span className="text-[13px] font-semibold tabular-nums text-on-surface">
                  Grade B • 82/100
                </span>
              </div>

              <p className="text-[15px] font-semibold text-on-surface">
                2 urgent things to fix first
              </p>

              <div className="divide-y divide-outline-subtle overflow-hidden rounded-lg border border-outline-subtle">
                <div className="flex items-center justify-between gap-3 bg-surface px-4 py-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="text-[13px] font-semibold text-on-surface">
                      DMARC
                    </span>
                    <span className="rounded-full bg-error-container px-2 py-0.5 text-[11px] font-semibold uppercase text-on-error-container">
                      Fail
                    </span>
                  </div>
                  <span className="truncate text-[13px] text-on-surface-muted">
                    No DMARC record found
                  </span>
                </div>

                <div className="flex items-center justify-between gap-3 bg-surface px-4 py-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="text-[13px] font-semibold text-on-surface">
                      SPF
                    </span>
                    <span className="rounded-full bg-pass-container px-2 py-0.5 text-[11px] font-semibold uppercase text-on-pass-container">
                      Pass
                    </span>
                  </div>
                  <span className="truncate text-[13px] text-on-surface-muted">
                    Managed by Red Sift OnDMARC (7/10 lookups)
                  </span>
                </div>

                <div className="flex items-center justify-between gap-3 bg-surface px-4 py-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="text-[13px] font-semibold text-on-surface">
                      DKIM
                    </span>
                    <span className="rounded-full bg-unassessed-container px-2 py-0.5 text-[11px] font-semibold uppercase text-on-unassessed-container">
                      Not Assessed
                    </span>
                  </div>
                  <span className="truncate text-[13px] text-on-surface-muted">
                    Custom selector in use
                  </span>
                </div>
              </div>

              <div className="flex flex-col gap-1.5 rounded-lg bg-surface-subtle p-3.5">
                <span className="text-[11px] font-semibold uppercase tracking-wide text-on-surface-muted">
                  DNS record to add (Cloudflare)
                </span>
                <code className="overflow-x-auto font-mono text-[12px] text-on-surface">
                  TXT &nbsp; _dmarc &nbsp; v=DMARC1; p=none;
                  rua=mailto:dmarc@next.co.uk
                </code>
              </div>
            </div>
          </div>
        </section>

        {/* 4. Why Store Owners Check Their Domain */}
        <section
          aria-label="Benefits for online sellers"
          className="bg-surface px-4 py-16 sm:px-8"
        >
          <div className="mx-auto flex max-w-6xl flex-col gap-10">
            <h2 className="mx-auto max-w-2xl text-center text-[28px] font-bold leading-[36px] tracking-[-0.25px] text-on-surface sm:text-[32px] sm:leading-[40px]">
              Built for Online Sellers Who Want Customers to Trust Every Email
            </h2>

            <div className="grid grid-cols-1 items-stretch gap-6 md:grid-cols-3">
              <Card className="flex h-full flex-col gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary-container text-primary">
                  <ShieldAlert className="h-5 w-5" aria-hidden="true" />
                </div>
                <h3 className="text-[18px] font-semibold text-on-surface">
                  Stop Order &amp; Invoice Spoofing
                </h3>
                <p className="text-[15px] text-on-surface-subtle">
                  Prevent scammers from sending fake payment-change emails using
                  your shop&apos;s domain (
                  <span className="font-mono text-[13px]">
                    orders@yourstore.co.uk
                  </span>
                  ).
                </p>
              </Card>

              <Card className="flex h-full flex-col gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary-container text-primary">
                  <MailCheck className="h-5 w-5" aria-hidden="true" />
                </div>
                <h3 className="text-[18px] font-semibold text-on-surface">
                  Keep Receipts Out of Spam
                </h3>
                <p className="text-[15px] text-on-surface-subtle">
                  Meet Google and Yahoo sender requirements (SPF, DKIM, DMARC)
                  so order confirmations land in the inbox.
                </p>
              </Card>

              <Card className="flex h-full flex-col gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary-container text-primary">
                  <BellRing className="h-5 w-5" aria-hidden="true" />
                </div>
                <h3 className="text-[18px] font-semibold text-on-surface">
                  Catch Silent DNS Breaks Early
                </h3>
                <p className="text-[15px] text-on-surface-subtle">
                  Spot domain expiry risks, blocklist listings, or misconfigured
                  mail servers before customers complain.
                </p>
              </Card>
            </div>
          </div>
        </section>

        {/* 5. 3-Step Journey Strip */}
        <section
          id="how-it-works"
          className="scroll-mt-[65px] border-y border-outline-subtle bg-surface-subtle px-4 py-16 sm:px-8"
        >
          <div className="mx-auto flex max-w-6xl flex-col gap-8">
            <h2 className="text-center text-[28px] font-bold tracking-[-0.25px] text-on-surface sm:text-[32px]">
              How It Works
            </h2>

            <div className="grid grid-cols-1 items-stretch gap-6 md:grid-cols-3">
              <Card
                variant="elevated"
                className="flex h-full flex-col justify-between gap-4"
              >
                <div className="flex flex-col gap-2">
                  <h3 className="text-[18px] font-semibold text-on-surface">
                    1. SCAN
                  </h3>
                  <p className="text-[15px] text-on-surface-subtle">
                    Real DNS &amp; policy checks across 12 critical
                    deliverability and security records.
                  </p>
                </div>
                <span className="text-[12px] font-semibold text-primary">
                  No login required
                </span>
              </Card>

              <Card
                variant="elevated"
                className="flex h-full flex-col justify-between gap-4"
              >
                <div className="flex flex-col gap-2">
                  <h3 className="text-[18px] font-semibold text-on-surface">
                    2. FIX
                  </h3>
                  <p className="text-[15px] text-on-surface-subtle">
                    Plain-English steps and exact DNS records tailored to your
                    DNS host.
                  </p>
                </div>
                <span className="text-[12px] font-semibold text-primary">
                  Zero automatic DNS edits
                </span>
              </Card>

              <Card
                variant="elevated"
                className="flex h-full flex-col justify-between gap-4"
              >
                <div className="flex flex-col gap-2">
                  <h3 className="text-[18px] font-semibold text-on-surface">
                    3. PROTECT
                  </h3>
                  <p className="text-[15px] text-on-surface-subtle">
                    Save scan history, monitor changes, and verify fixes over
                    time.
                  </p>
                </div>
                <span className="text-[12px] font-semibold text-primary">
                  Evidence-backed scoring
                </span>
              </Card>
            </div>
          </div>
        </section>

        {/* 6. 12 Checks Coverage Grid */}
        <section
          id="checks-covered"
          className="scroll-mt-[65px] bg-surface px-4 py-16 sm:px-8"
        >
          <div className="mx-auto flex max-w-6xl flex-col gap-8">
            <div className="max-w-2xl">
              <h2 className="text-[28px] font-bold tracking-[-0.25px] text-on-surface sm:text-[32px]">
                12 Essential Checks for Storefront Email &amp; Domain Health
              </h2>
              <p className="mt-2 text-[15px] text-on-surface-subtle">
                Every check reports real observed records and distinguishes
                failures from checks that could not be assessed.
              </p>
            </div>

            <ChecksCoverageGrid />

            <p className="text-[13px] text-on-surface-muted">
              Every report also includes{' '}
              <strong className="font-medium text-on-surface-subtle">
                Domain Basics
              </strong>{' '}
              (web IPv4/IPv6 and nameserver hosting details) for quick context.
            </p>
          </div>
        </section>

        {/* 7. Plain-English FAQ Accordion */}
        <section
          id="faq"
          aria-label="Frequently asked questions"
          className="scroll-mt-[65px] border-t border-outline-subtle bg-surface-subtle px-4 py-16 sm:px-8"
        >
          <div className="mx-auto flex max-w-3xl flex-col gap-8">
            <h2 className="text-center text-[28px] font-bold tracking-[-0.25px] text-on-surface sm:text-[32px]">
              Frequently Asked Questions
            </h2>
            <LandingFaq />
          </div>
        </section>

        {/* 8. Bottom CTA Band */}
        <section
          aria-label="Call to action"
          className="border-t border-outline-subtle bg-surface px-4 py-16 sm:px-8"
        >
          <div className="mx-auto flex max-w-3xl flex-col items-center gap-5 text-center">
            <h2 className="text-[28px] font-bold tracking-[-0.25px] text-on-surface sm:text-[32px]">
              Check your store domain in 15 seconds
            </h2>
            <div className="flex flex-wrap items-center justify-center gap-3">
              <a
                href="#hero-scanner"
                className={getButtonClassName('primary', 'md')}
              >
                Scan a Domain
              </a>
              <Link
                href="/login"
                className={getButtonClassName('secondary', 'md')}
              >
                Sign In to Workspace
              </Link>
            </div>
          </div>
        </section>
      </main>

      <PublicFooter />
    </div>
  );
}
