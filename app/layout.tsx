import type { Metadata } from 'next';
import { Plus_Jakarta_Sans, DM_Sans, JetBrains_Mono } from 'next/font/google';
import './globals.css';

const plusJakartaSans = Plus_Jakarta_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-plus-jakarta',
  display: 'swap',
});

const dmSans = DM_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-dm-sans',
  display: 'swap',
});

const jetBrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-jetbrains-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'LensAudit — Web2 & Web3 Passive Security Auditor',
  description:
    'Passive static security analysis workbench and downloadable Chrome Extension (MV3) for inspecting HTML, CSS, JS, JSON, endpoints, third-party scripts, sensitive data patterns, and Web2/Web3 configuration risks.',
  openGraph: {
    title: 'LensAudit — Web2 & Web3 Passive Security Auditor',
    description:
      'Analyze web assets passively, discover API paths and third-party dependencies, review Web2/Web3 checklists, and export detailed remediation reports.',
    type: 'website',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'LensAudit — Web2 & Web3 Passive Security Auditor',
    description:
      'Analyze web assets passively, discover API paths and third-party dependencies, review Web2/Web3 checklists, and export detailed remediation reports.',
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${plusJakartaSans.variable} ${dmSans.variable} ${jetBrainsMono.variable}`}
    >
      <body
        className="font-sans antialiased bg-slate-50 text-slate-900 selection:bg-blue-100 selection:text-blue-900"
        suppressHydrationWarning
      >
        {children}
      </body>
    </html>
  );
}
