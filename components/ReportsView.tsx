'use client';

import { Download, FileJson, FileSpreadsheet, FileText, Printer, ShieldCheck } from 'lucide-react';
import {
  generateCsvReport,
  generateHtmlReport,
  generateJsonReport,
  generateMarkdownReport,
  generateSarifReport,
} from '@/lib/reportGenerator';
import type { ScanReport } from '@/lib/types';
import { SeverityLabel } from './SeverityLabel';

interface ReportsViewProps {
  report: ScanReport | null;
  onNavigateOverview: () => void;
}

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ReportsView({ report, onNavigateOverview }: ReportsViewProps) {
  if (!report) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-12 text-center">
        <h2 className="font-display text-lg font-semibold text-slate-900">No Report Available</h2>
        <p className="text-sm text-slate-600 mt-1 max-w-md mx-auto">
          Run a passive audit first to preview and export detailed HTML, Markdown, or JSON security reports.
        </p>
        <button
          type="button"
          onClick={onNavigateOverview}
          className="mt-5 px-4 py-2 rounded-lg bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800"
        >
          Go to Overview
        </button>
      </div>
    );
  }

  const slug = report.targetName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'audit';

  return (
    <div className="space-y-6">
      {/* Export Actions */}
      <div className="no-print bg-white border border-slate-200 rounded-xl p-5 max-w-4xl flex flex-col gap-3.5">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900">Export Security Report</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Sensitive matches are masked in all default exports for safe sharing with engineering teams.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => triggerDownload(`lensaudit-${slug}.html`, generateHtmlReport(report), 'text/html;charset=utf-8')}
            className="px-3.5 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            HTML Report
          </button>
          <button
            type="button"
            onClick={() => triggerDownload(`lensaudit-${slug}.md`, generateMarkdownReport(report), 'text/markdown;charset=utf-8')}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-semibold hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            Markdown
          </button>
          <button
            type="button"
            onClick={() => triggerDownload(`lensaudit-${slug}.json`, generateJsonReport(report, false), 'application/json;charset=utf-8')}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-semibold hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
            JSON
          </button>
          <button
            type="button"
            onClick={() => triggerDownload(`lensaudit-${slug}.sarif`, generateSarifReport(report), 'application/sarif+json;charset=utf-8')}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-semibold hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            SARIF
          </button>
          <button
            type="button"
            onClick={() => triggerDownload(`lensaudit-${slug}.csv`, generateCsvReport(report), 'text/csv;charset=utf-8')}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-semibold hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
            CSV
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-semibold hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Printer className="h-3.5 w-3.5" aria-hidden="true" />
            Print / PDF
          </button>
        </div>
      </div>

      {/* Printable Preview */}
      <article className="print-full bg-white border border-slate-200 rounded-xl p-8 max-w-4xl space-y-6">
        <header className="border-b border-slate-200 pb-5">
          <h1 className="font-display text-2xl font-semibold text-slate-900 tracking-tight">
            LensAudit Security Review Report
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            {report.targetName}
            {report.targetUrl ? ` · ${report.targetUrl}` : ''} · {new Date(report.scannedAt).toUTCString()}
          </p>
          <p className="text-xs text-slate-500 mt-3 leading-relaxed">
            Generated via passive static analysis of HTML, CSS, JavaScript, JSON, configuration, and response header metadata without active exploitation payloads or unauthorized path probing.
          </p>
        </header>

        <section className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {(
            [
              ['Critical', report.summary.critical, 'text-red-700'],
              ['High', report.summary.high, 'text-orange-700'],
              ['Medium', report.summary.medium, 'text-amber-700'],
              ['Low', report.summary.low, 'text-blue-700'],
              ['Endpoints', report.summary.endpointsFound, 'text-slate-900'],
            ] as const
          ).map(([label, num, cls]) => (
            <div key={label} className="border border-slate-200 rounded-lg p-3">
              <div className={`font-mono text-2xl font-semibold tabular-nums ${cls}`}>{num}</div>
              <div className="text-xs text-slate-500">{label}</div>
            </div>
          ))}
        </section>

        <section className="space-y-4">
          <h2 className="font-display text-base font-semibold text-slate-900 border-b border-slate-200 pb-2">
            Active Findings Detail ({report.findings.filter((f) => !f.suppressed).length})
          </h2>
          {report.findings.filter((f) => !f.suppressed).length === 0 ? (
            <p className="text-sm text-slate-600">No active static findings matched.</p>
          ) : (
            <div className="space-y-4">
              {report.findings.filter((f) => !f.suppressed).map((f, idx) => (
                <div key={f.id} className="border border-slate-200 rounded-lg p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <SeverityLabel severity={f.severity} />
                      <h3 className="text-sm font-semibold text-slate-900">
                        {idx + 1}. {f.title}
                      </h3>
                    </div>
                    <span className="text-xs font-mono text-slate-500">
                      {f.file}:{f.line}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500">
                    {f.ruleId} · {f.standardRef} · Status: {f.status}
                  </p>
                  <pre className="p-2.5 rounded bg-slate-50 border border-slate-200 font-mono text-xs text-slate-800 whitespace-pre-wrap break-all">
                    {f.evidenceMasked}
                  </pre>
                  <p className="text-xs text-slate-700">
                    <strong>Risk:</strong> {f.description}
                  </p>
                  <p className="text-xs text-slate-700">
                    <strong>Remediation:</strong> {f.remediation}
                  </p>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="space-y-2">
          <h2 className="font-display text-base font-semibold text-slate-900 border-b border-slate-200 pb-2">
            Inventory Summary
          </h2>
          <p className="text-xs text-slate-600 tabular-nums">
            {report.summary.filesAnalyzed} files inspected · {report.summary.endpointsFound} endpoints/paths discovered ·{' '}
            {report.summary.subdomainsFound} subdomains · {report.summary.interestingParamsFound ?? 0} interesting parameters ·{' '}
            {report.summary.librariesFound ?? 0} libraries fingerprinted · {report.summary.thirdPartyDomains} third-party domains ·{' '}
            {report.summary.sensitiveMatches} masked sensitive patterns · {report.headerAudit.length} HTTP headers audited.
          </p>
        </section>
      </article>
    </div>
  );
}
