'use client';

import { ChevronDown, ChevronUp } from 'lucide-react';
import { useState } from 'react';

const FAQ_ITEMS = [
  {
    id: 'faq-1',
    question: 'Will scanning change my DNS or affect live email?',
    answer:
      'No. DomainPulse performs 100% read-only public DNS and RDAP lookups. It never modifies your records or reads your emails.',
  },
  {
    id: 'faq-2',
    question: 'Do I need an account to run a check?',
    answer:
      'No. Public scans work instantly without signing in. You only need a free workspace account to save scan history and monitor domains.',
  },
  {
    id: 'faq-3',
    question: "Why does DKIM sometimes say it couldn't check automatically?",
    answer:
      'Public DNS cannot list every custom DKIM selector on a domain; if your provider uses a non-standard selector name, we tell you clearly instead of guessing wrong.',
  },
  {
    id: 'faq-4',
    question: "How do I fix issues if I'm not technical?",
    answer:
      'Every finding includes the exact DNS record to add and step-by-step instructions for your detected DNS host (like Cloudflare, GoDaddy, or 123 Reg).',
  },
];

export function LandingFaq() {
  const [openId, setOpenId] = useState<string | null>('faq-1');

  return (
    <div className="divide-y divide-outline-subtle overflow-hidden rounded-xl border border-outline-subtle bg-surface">
      {FAQ_ITEMS.map((item) => {
        const isOpen = openId === item.id;
        return (
          <div key={item.id}>
            <button
              type="button"
              aria-expanded={isOpen}
              aria-controls={item.id}
              onClick={() => setOpenId(isOpen ? null : item.id)}
              className="flex w-full cursor-pointer items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-surface-subtle"
            >
              <span className="text-[15px] font-semibold text-on-surface">
                {item.question}
              </span>
              {isOpen ? (
                <ChevronUp
                  className="h-5 w-5 shrink-0 text-on-surface-muted"
                  aria-hidden="true"
                />
              ) : (
                <ChevronDown
                  className="h-5 w-5 shrink-0 text-on-surface-muted"
                  aria-hidden="true"
                />
              )}
            </button>
            {isOpen && (
              <div
                id={item.id}
                className="px-6 pb-5 text-[15px] leading-[22px] text-on-surface-subtle"
              >
                {item.answer}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
