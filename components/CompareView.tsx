'use client';

import { useMemo, useState } from 'react';
import { GitCompareArrows } from 'lucide-react';
import { diffScanReports } from '@/lib/scanDiff';
import type { ScanReport } from '@/lib/types';
import { SeverityLabel } from './SeverityLabel';

interface CompareViewProps {
  history: ScanReport[];
  onNavigateOverview: () => void;
}

export function CompareView({ history, onNavigateOverview }: CompareViewProps) {
  const [baselineId, setBaselineId] = useState<string>('');
  const [currentId, setCurrentId] = useState<string>('');

  const baseline = useMemo(
    () => history.find((r) => r.id === baselineId) ?? history[1] ?? history[0] ?? null,
    [history, baselineId]
  );
  const current = useMemo(
    () => history.find((r) => r.id === currentId) ?? history[0] ?? null,
    [history, currentId]
  );

  const diff = useMemo(() => {
    if (!baseline || !current) return null;
    return diffScanReports(baseline, current);
  }, [baseline, current]);

  if (history.length < 2) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-12 text-center">
        <GitCompareArrows className="h-8 w-8 text-slate-400 mx-auto mb-3" aria-hidden="true" />
        <h2 className="font-display text-lg font-semibold text-slate-900">Need Two Saved Scans to Compare</h2>
        <p className="text-sm text-slate-600 mt-1 max-w-md mx-auto">
          Run or load a second scan (for example, the Web2 Storefront sample alongside the Web3 Swap dApp) to track new/resolved findings, endpoint drift, and library changes.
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

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-5 flex flex-col xl:flex-row xl:items-end justify-between gap-4">
        <div className="min-w-0">
          <h2 className="font-display text-xl font-semibold text-slate-900 tracking-tight">
            Scan Diff &amp; Drift Analysis
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Compare any two saved scan snapshots to identify regressions, resolved issues, new endpoints, and library version changes.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 w-full xl:w-auto xl:shrink-0">
          <div className="min-w-0">
            <label htmlFor="diff-baseline" className="block text-[11px] font-semibold text-slate-500 mb-1">
              Baseline Snapshot
            </label>
            <select
              id="diff-baseline"
              value={baseline?.id ?? ''}
              onChange={(e) => setBaselineId(e.target.value)}
              className="w-full xl:w-56 h-9 px-2.5 rounded-lg border border-slate-300 bg-white text-xs text-slate-900 truncate"
            >
              {history.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.targetName} ({h.summary.totalFindings})
                </option>
              ))}
            </select>
          </div>
          <div className="min-w-0">
            <label htmlFor="diff-current" className="block text-[11px] font-semibold text-slate-500 mb-1">
              Current Snapshot
            </label>
            <select
              id="diff-current"
              value={current?.id ?? ''}
              onChange={(e) => setCurrentId(e.target.value)}
              className="w-full xl:w-56 h-9 px-2.5 rounded-lg border border-slate-300 bg-white text-xs text-slate-900 truncate"
            >
              {history.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.targetName} ({h.summary.totalFindings})
                </option>
              ))}
            </select>
          </div>
        </div>
      </section>

      {diff ? (
        <>
          <section className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">New Findings</p>
              <p className="font-mono text-2xl font-semibold text-red-700 tabular-nums mt-1">
                +{diff.newFindings.length}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Resolved</p>
              <p className="font-mono text-2xl font-semibold text-emerald-700 tabular-nums mt-1">
                -{diff.resolvedFindings.length}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Unchanged</p>
              <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums mt-1">
                {diff.unchangedCount}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Added Endpoints</p>
              <p className="font-mono text-2xl font-semibold text-blue-700 tabular-nums mt-1">
                +{diff.addedEndpoints.length}
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4 col-span-2 lg:col-span-1">
              <p className="text-xs font-medium text-slate-500">Library Changes</p>
              <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums mt-1">
                {diff.libraryChanges.length}
              </p>
            </div>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 font-display text-sm font-semibold text-slate-900">
                New Active Findings ({diff.newFindings.length})
              </div>
              {diff.newFindings.length === 0 ? (
                <p className="p-6 text-xs text-slate-500">No new findings introduced relative to baseline.</p>
              ) : (
                <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto">
                  {diff.newFindings.map((f) => (
                    <div key={f.id} className="px-5 py-3 space-y-1">
                      <div className="flex items-center gap-2">
                        <SeverityLabel severity={f.severity} />
                        <span className="font-mono text-[11px] text-slate-500">{f.file}:{f.line}</span>
                      </div>
                      <p className="text-xs font-semibold text-slate-900">{f.title}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 font-display text-sm font-semibold text-slate-900">
                Resolved Findings ({diff.resolvedFindings.length})
              </div>
              {diff.resolvedFindings.length === 0 ? (
                <p className="p-6 text-xs text-slate-500">No baseline findings were resolved in the current scan.</p>
              ) : (
                <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto">
                  {diff.resolvedFindings.map((f) => (
                    <div key={f.id} className="px-5 py-3 space-y-1">
                      <div className="flex items-center gap-2">
                        <SeverityLabel severity={f.severity} />
                        <span className="font-mono text-[11px] text-slate-500">{f.file}:{f.line}</span>
                      </div>
                      <p className="text-xs font-semibold text-slate-700 line-through">{f.title}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 font-display text-sm font-semibold text-slate-900">
                Added Endpoints &amp; Subdomains ({diff.addedEndpoints.length} / {diff.addedSubdomains.length})
              </div>
              <div className="p-5 space-y-2 max-h-72 overflow-y-auto font-mono text-xs text-slate-700">
                {diff.addedEndpoints.map((e) => (
                  <div key={e}>+ [ep] {e}</div>
                ))}
                {diff.addedSubdomains.map((s) => (
                  <div key={s} className="text-blue-700">+ [sub] {s}</div>
                ))}
                {diff.addedEndpoints.length === 0 && diff.addedSubdomains.length === 0 ? (
                  <p className="font-sans text-slate-500">No new endpoints or subdomains observed.</p>
                ) : null}
              </div>
            </section>

            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-200 font-display text-sm font-semibold text-slate-900">
                Library Drift ({diff.libraryChanges.length})
              </div>
              {diff.libraryChanges.length === 0 ? (
                <p className="p-6 text-xs text-slate-500">No library version changes detected.</p>
              ) : (
                <div className="divide-y divide-slate-100">
                  {diff.libraryChanges.map((lc) => (
                    <div key={lc.name} className="px-5 py-2.5 flex items-center justify-between text-xs">
                      <span className="font-semibold text-slate-900">{lc.name}</span>
                      <span className="font-mono text-slate-600">
                        {lc.change === 'added'
                          ? `Added (${lc.after || 'inferred'})`
                          : lc.change === 'removed'
                            ? `Removed (${lc.before || 'inferred'})`
                            : `${lc.before || '?'} -> ${lc.after || '?'}`}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
