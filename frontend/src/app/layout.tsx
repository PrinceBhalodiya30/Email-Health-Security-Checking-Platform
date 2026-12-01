import type { Metadata } from 'next';
import {
  Instrument_Sans,
  Red_Hat_Text,
  Source_Code_Pro,
} from 'next/font/google';
import '@/styles/globals.css';
import { Providers } from './providers';

const redHatText = Red_Hat_Text({
  subsets: ['latin'],
  weight: ['600', '700'],
  variable: '--font-red-hat-text',
});

const instrumentSans = Instrument_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-instrument-sans',
});

const sourceCodePro = Source_Code_Pro({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-source-code-pro',
});

export const metadata: Metadata = {
  title: 'DomainPulse — Email Health & Security Platform for Online Sellers',
  description:
    'Read-only DNS and email security diagnostics across MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and domain health.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${redHatText.variable} ${instrumentSans.variable} ${sourceCodePro.variable}`}
    >
      <body className="min-h-screen bg-surface text-on-surface antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
