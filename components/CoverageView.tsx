'use client';

import { useMemo, useState } from 'react';
import { ArrowUpRight, CheckSquare, ChevronDown, ChevronRight, Square } from 'lucide-react';
import { COVERAGE_CATALOG } from '@/lib/coverageCatalog';
import type { ScanReport } from '@/lib/types';

interface CoverageViewProps {
  report: ScanReport | null;
  onToggleChecklistItem: (key: string) => void;
  onOpenFindingsForCoverage: (coverageId: string) => void;
}

const METHOD_LABEL: Record<string, { label: string; colorClass: string }> = {
  'automated-static': { label: 'Automated Static', colorClass: 'text-blue-700' },
  'passive-header-dom': { label: 'Passive Header / DOM', colorClass: 'text-emerald-700' },
  'manual-review': { label: 'Manual Architecture Review', colorClass: 'text-slate-600' },
};

export function CoverageView({
  report,
  onToggleChecklistItem,
  onOpenFindingsForCoverage,
}: CoverageViewProps) {
  const [scopeFilter, setScopeFilter] = useState<'all' | 'web2' | 'web3'>('all');
  const [expandedId, setExpandedId] = useState<string | null>(COVERAGE_CATALOG[0]?.id ?? null);

  const items = useMemo(() => {
    return COVERAGE_CATALOG.filter((c) => {
      if (scopeFilter === 'all') return true;
      return c.scope === scopeFilter || c.scope === 'shared';
    });
  }, [scopeFilter]);

  const checklistState = report?.checklistState ?? {};
  const totalChecks = items.reduce((acc, c) => acc + c.checklist.length, 0);
  const completedChecks = items.reduce(
    (acc, c) =>
      acc +
      c.checklist.filter((_, idx) => Boolean(checklistState[`${c.id}:${idx}`])).length,
    0
  );

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900">
            Web2 &amp; Web3 Defensive Coverage Matrix
          </h2>
          <p className="text-sm text-slate-600 mt-1 max-w-2xl">
            Every requested vulnerability class is mapped transparently by whether passive client/header analysis can flag indicators automatically or whether authorized server-side review is required.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-4 shrink-0">
          <div className="text-right">
            <p className="text-xs text-slate-500">Checklist progress</p>
            <p className="font-mono text-base font-semibold text-slate-900 tabular-nums">
              {completedChecks} / {totalChecks}
            </p>
          </div>
          <div className="inline-flex items-center p-1 bg-slate-100 rounded-lg" role="group" aria-label="Filter coverage scope">
            {(
              [
                ['all', 'All'],
                ['web2', 'Web2'],
                ['web3', 'Web3'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setScopeFilter(val)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                  scopeFilter === val ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200">
        {items.map((cat) => {
          const isOpen = expandedId === cat.id;
          const matchCount = report
            ? report.findings.filter((f) => f.coverageIds.includes(cat.id)).length
            : 0;
          const method = METHOD_LABEL[cat.detectionMethod];
          const doneCount = cat.checklist.filter((_, idx) => Boolean(checklistState[`${cat.id}:${idx}`])).length;

          return (
            <div key={cat.id}>
              <button
                type="button"
                onClick={() => setExpandedId(isOpen ? null : cat.id)}
                aria-expanded={isOpen}
                className="w-full px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-left hover:bg-slate-50 transition-colors"
              >
                <div className="flex items-start gap-3 min-w-0">
                  {isOpen ? (
                    <ChevronDown className="h-4 w-4 text-slate-400 mt-1 shrink-0" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-slate-400 mt-1 shrink-0" aria-hidden="true" />
                  )}
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-slate-900">{cat.title}</h3>
                    <p className="text-xs text-slate-500 mt-0.5">
                      {cat.group} · {cat.owaspOrStandard} · <span className={`font-semibold ${method.colorClass}`}>{method.label}</span>
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-5 shrink-0 pl-7 sm:pl-0 text-xs tabular-nums">
                  <span className="text-slate-500">
                    {doneCount}/{cat.checklist.length} checked
                  </span>
                  <span
                    className={`font-mono font-semibold ${
                      matchCount > 0 ? 'text-orange-700' : 'text-slate-400'
                    }`}
                  >
                    {matchCount} {matchCount === 1 ? 'match' : 'matches'}
                  </span>
                </div>
              </button>

              {isOpen && (
                <div className="px-6 pb-5 pt-1 sm:pl-13 bg-slate-50/60 border-t border-slate-100 space-y-4">
                  <p className="text-sm text-slate-700">{cat.detectionSummary}</p>
                  <div className="text-xs text-slate-600">
                    <strong className="text-slate-800">Recommended Defense:</strong> {cat.remediationSummary}
                  </div>
                  <div className="space-y-2">
                    <p className="text-xs font-semibold text-slate-700">Verification Checklist</p>
                    {cat.checklist.map((item, idx) => {
                      const key = `${cat.id}:${idx}`;
                      const checked = Boolean(checklistState[key]);
                      return (
                        <button
                          key={key}
                          type="button"
                          onClick={() => onToggleChecklistItem(key)}
                          className="w-full flex items-start gap-2.5 text-left text-xs text-slate-700 hover:text-slate-900 py-1"
                        >
                          {checked ? (
                            <CheckSquare className="h-4 w-4 text-blue-700 shrink-0 mt-0.5" aria-hidden="true" />
                          ) : (
                            <Square className="h-4 w-4 text-slate-400 shrink-0 mt-0.5" aria-hidden="true" />
                          )}
                          <span className={checked ? 'line-through text-slate-500' : ''}>{item}</span>
                        </button>
                      );
                    })}
                  </div>
                  {matchCount > 0 && (
                    <button
                      type="button"
                      onClick={() => onOpenFindingsForCoverage(cat.id)}
                      className="inline-flex items-center gap-1 text-xs font-semibold text-blue-700 hover:text-blue-800"
                    >
                      Inspect {matchCount} matching {matchCount === 1 ? 'finding' : 'findings'}
                      <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
