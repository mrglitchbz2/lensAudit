'use client';

import { useMemo, useState } from 'react';
import { Check, Code2, Copy, Eye, EyeOff, Search, X } from 'lucide-react';
import { extractCodeContext } from '@/lib/largeFileScanner';
import type { ArchitectureScope, Finding, ScanReport, Severity, TriageStatus } from '@/lib/types';
import { SeverityLabel } from './SeverityLabel';

interface FindingsViewProps {
  report: ScanReport | null;
  initialCoverageFilter: string | null;
  onClearCoverageFilter: () => void;
  onUpdateFindingStatus: (findingId: string, status: TriageStatus) => void;
  onOpenInEditor: (file: string, line: number) => void;
  onNavigateOverview: () => void;
}

export function FindingsView({
  report,
  initialCoverageFilter,
  onClearCoverageFilter,
  onUpdateFindingStatus,
  onOpenInEditor,
  onNavigateOverview,
}: FindingsViewProps) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [scopeFilter, setScopeFilter] = useState<'all' | ArchitectureScope>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | TriageStatus>('all');
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [revealSecret, setRevealSecret] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const findings = useMemo(() => report?.findings ?? [], [report]);
  const suppressedTotal = useMemo(() => findings.filter((f) => f.suppressed).length, [findings]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (!showSuppressed && f.suppressed) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (scopeFilter !== 'all' && f.scope !== scopeFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (initialCoverageFilter && !f.coverageIds.includes(initialCoverageFilter)) return false;
      if (q) {
        const hay = `${f.title} ${f.ruleId} ${f.category} ${f.file} ${f.standardRef} ${f.evidenceMasked} ${f.analysisEngine || ''} ${f.taintFlow || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, search, severityFilter, scopeFilter, statusFilter, initialCoverageFilter, showSuppressed]);

  const selected: Finding | null = useMemo(
    () => findings.find((f) => f.id === selectedId) ?? null,
    [findings, selectedId]
  );

  const selectedAsset = useMemo(() => {
    if (!selected || !report) return null;
    return report.assets.find((a) => a.name === selected.file) ?? null;
  }, [selected, report]);

  const contextPreview = useMemo(() => {
    if (!selected || !selectedAsset || !selectedAsset.content) return null;
    return extractCodeContext(selectedAsset.content, selected.line, {
      radius: 4,
      column: selected.column,
      snippetHint: selected.evidenceMasked,
      maxLineChars: 240,
    });
  }, [selected, selectedAsset]);

  const handleCopyFinding = async (f: Finding) => {
    const text = `[${f.severity.toUpperCase()}] ${f.title}\nRule: ${f.ruleId} (${f.standardRef})\nEngine: ${f.analysisEngine || 'regex'} · Confidence: ${f.confidenceScore ?? f.confidence}\nLocation: ${f.file}:${f.line}\nEvidence: ${f.evidenceMasked}\nRisk: ${f.description}\nRemediation: ${f.remediation}`;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(f.id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard may be restricted in sandbox
    }
  };

  if (!report) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-12 text-center">
        <h2 className="font-display text-lg font-semibold text-slate-900">No Active Audit Yet</h2>
        <p className="text-sm text-slate-600 mt-1 max-w-md mx-auto">
          Run a passive URL scan, upload assets, or load a synthetic sample bundle to inspect findings.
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
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="bg-white border border-slate-200 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center gap-3 justify-between">
        <div className="relative flex-1 max-w-md">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
          <label htmlFor="findings-search" className="sr-only">
            Search findings
          </label>
          <input
            id="findings-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule, AST, taint, file, or CWE..."
            className="w-full h-9 pl-9 pr-3 rounded-lg border border-slate-300 text-sm text-slate-900 placeholder:text-slate-400"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-lg" role="group" aria-label="Filter by severity">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 text-xs font-semibold rounded-md capitalize whitespace-nowrap transition-colors ${
                  severityFilter === sev
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <label htmlFor="scope-select" className="sr-only">Filter by architecture scope</label>
          <select
            id="scope-select"
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value as 'all' | ArchitectureScope)}
            className="h-8 px-2.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700"
          >
            <option value="all">All Scopes</option>
            <option value="web2">Web2</option>
            <option value="web3">Web3</option>
            <option value="shared">Shared</option>
          </select>

          <label htmlFor="status-select" className="sr-only">Filter by triage status</label>
          <select
            id="status-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | TriageStatus)}
            className="h-8 px-2.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="reviewed">Reviewed</option>
            <option value="accepted">Accepted Risk</option>
          </select>

          {suppressedTotal > 0 && (
            <button
              type="button"
              onClick={() => setShowSuppressed((v) => !v)}
              className={`h-8 px-2.5 rounded-lg border text-xs font-semibold whitespace-nowrap transition-colors ${
                showSuppressed
                  ? 'border-blue-600 bg-blue-50 text-blue-800'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {showSuppressed ? `Hide suppressed (${suppressedTotal})` : `Show suppressed (${suppressedTotal})`}
            </button>
          )}
        </div>
      </div>

      {initialCoverageFilter && (
        <div className="flex items-center justify-between px-4 py-2 bg-blue-50 border border-blue-200 rounded-lg text-xs text-blue-900">
          <span>
            Filtered to coverage category: <strong className="font-mono">{initialCoverageFilter}</strong>
          </span>
          <button type="button" onClick={onClearCoverageFilter} className="font-semibold underline hover:text-blue-700">
            Clear filter
          </button>
        </div>
      )}

      {/* Findings Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <span>
            Showing <strong className="text-slate-900 tabular-nums">{filtered.length}</strong> findings
            {suppressedTotal > 0 && !showSuppressed ? ` · ${suppressedTotal} likely false positives suppressed` : ''}
          </span>
          <span>Click any row to inspect masked evidence, engine metadata, and remediation</span>
        </div>

        {filtered.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-600">
            No findings match your current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                  <th className="text-left px-5 py-2.5 whitespace-nowrap">Severity</th>
                  <th className="text-left px-4 py-2.5">Finding</th>
                  <th className="text-left px-4 py-2.5 whitespace-nowrap">Engine</th>
                  <th className="text-right px-4 py-2.5 whitespace-nowrap">Conf.</th>
                  <th className="text-left px-4 py-2.5 whitespace-nowrap">Location</th>
                  <th className="text-left px-5 py-2.5 whitespace-nowrap">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((f) => {
                  const isSelected = selected?.id === f.id;
                  return (
                    <tr
                      key={f.id}
                      onClick={() => {
                        setSelectedId(f.id);
                        setRevealSecret(false);
                      }}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-blue-50/60'
                          : f.suppressed
                            ? 'bg-slate-50/60 opacity-75 hover:opacity-100'
                            : 'hover:bg-slate-50'
                      }`}
                    >
                      <td className="px-5 py-3 whitespace-nowrap">
                        <SeverityLabel severity={f.severity} />
                      </td>
                      <td className="px-4 py-3 min-w-[260px]">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedId(f.id);
                            setRevealSecret(false);
                          }}
                          className="text-left font-medium text-slate-900 hover:text-blue-700 block"
                        >
                          {f.title}
                        </button>
                        <div className="text-xs text-slate-500 font-mono">
                          {f.ruleId} · {f.standardRef}
                          {f.taintFlow ? ` · Taint: ${f.taintFlow}` : ''}
                          {f.suppressed ? ` · Suppressed FP` : ''}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs font-mono text-slate-600 uppercase whitespace-nowrap">
                        {f.analysisEngine || 'regex'}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-700 tabular-nums whitespace-nowrap">
                        {f.confidenceScore ?? '—'}%
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-600 whitespace-nowrap">
                        {f.file}:{f.line}
                      </td>
                      <td className="px-5 py-3 text-xs font-medium capitalize text-slate-700 whitespace-nowrap">
                        {f.suppressed ? 'Suppressed' : f.status === 'accepted' ? 'Accepted Risk' : f.status}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Slide-over Detail Drawer */}
      {selected && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-slate-900/30"
          role="dialog"
          aria-modal="true"
          aria-labelledby="drawer-title"
          onClick={() => setSelectedId(null)}
        >
          <div
            className="w-full max-w-xl bg-white h-full border-l border-slate-200 overflow-y-auto p-6 flex flex-col gap-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-slate-200 pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-3 mb-2">
                  <SeverityLabel severity={selected.severity} />
                  <span className="text-xs text-slate-500 font-mono">
                    {selected.ruleId} · {(selected.analysisEngine || 'regex').toUpperCase()} · {selected.confidenceScore ?? selected.confidence}% confidence
                  </span>
                </div>
                <h3 id="drawer-title" className="font-display text-lg font-semibold text-slate-900">
                  {selected.title}
                </h3>
                <p className="text-xs text-slate-500 mt-1">
                  {selected.standardRef} · {selected.file}:{selected.line}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedId(null)}
                aria-label="Close finding details"
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 hover:text-slate-900"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>

            {selected.suppressed && (
              <div className="p-3 rounded-lg bg-slate-100 border border-slate-200 text-xs text-slate-700">
                <strong>Suppressed False Positive:</strong> {selected.suppressionReason}
              </div>
            )}

            {(selected.taintFlow || selected.entropyScore !== undefined) && (
              <div className="flex flex-wrap gap-4 text-xs text-slate-700 font-mono">
                {selected.taintFlow ? <span>Taint Flow: {selected.taintFlow}</span> : null}
                {selected.entropyScore !== undefined ? <span>Shannon Entropy: {selected.entropyScore} bits/char</span> : null}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex items-center p-1 bg-slate-100 rounded-lg" role="group" aria-label="Triage status">
                {(
                  [
                    ['open', 'Open'],
                    ['reviewed', 'Reviewed'],
                    ['accepted', 'Accepted Risk'],
                  ] as const
                ).map(([st, label]) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => onUpdateFindingStatus(selected.id, st)}
                    className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                      selected.status === st
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-2">
                {selectedAsset ? (
                  <button
                    type="button"
                    onClick={() => {
                      onOpenInEditor(selected.file, selected.line);
                      setSelectedId(null);
                    }}
                    className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-blue-700 text-white hover:bg-blue-800 inline-flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                    Open in Code Editor
                  </button>
                ) : null}
                <button
                  type="button"
                  onClick={() => handleCopyFinding(selected)}
                  className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  {copiedId === selected.id ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-green-700" aria-hidden="true" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      Copy Finding
                    </>
                  )}
                </button>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <h4 className="text-xs font-semibold text-slate-700">
                  Evidence Snippet {selected.hasSecretValue ? (revealSecret ? '(Unmasked locally)' : '(Masked)') : ''}
                </h4>
                {selected.hasSecretValue && selected.evidenceRaw ? (
                  <button
                    type="button"
                    onClick={() => setRevealSecret((v) => !v)}
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800"
                  >
                    {revealSecret ? <EyeOff className="h-3.5 w-3.5" aria-hidden="true" /> : <Eye className="h-3.5 w-3.5" aria-hidden="true" />}
                    {revealSecret ? 'Mask value' : 'Reveal locally'}
                  </button>
                ) : null}
              </div>
              <pre className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs font-mono text-slate-800 overflow-x-auto whitespace-pre-wrap break-all">
                {revealSecret && selected.evidenceRaw ? selected.evidenceRaw : selected.evidenceMasked}
              </pre>
            </div>

            {contextPreview ? (
              <div>
                <h4 className="text-xs font-semibold text-slate-700 mb-1.5">
                  Surrounding Code Context ({selected.file}:{selected.line} of {contextPreview.totalLines.toLocaleString()} lines)
                </h4>
                <div className="rounded-lg border border-slate-200 bg-slate-50 overflow-x-auto font-mono text-[11px] leading-relaxed">
                  {contextPreview.lines.map((cl) => (
                    <div
                      key={cl.lineNumber}
                      className={`flex ${cl.isTarget ? 'bg-red-50 text-red-950 font-medium' : 'text-slate-700'}`}
                    >
                      <span className="select-none w-12 shrink-0 text-right pr-2.5 py-0.5 text-slate-400 border-r border-slate-200 tabular-nums">
                        {cl.lineNumber}
                      </span>
                      <span className="pl-2.5 pr-3 py-0.5 whitespace-pre">{cl.text || ' '}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <div>
              <h4 className="text-xs font-semibold text-slate-700 mb-1">Risk Summary</h4>
              <p className="text-sm text-slate-700 leading-relaxed">{selected.description}</p>
            </div>

            <div>
              <h4 className="text-xs font-semibold text-slate-700 mb-1">Defensive Remediation</h4>
              <p className="text-sm text-slate-700 leading-relaxed">{selected.remediation}</p>
            </div>

            {selected.secureExample && (
              <div>
                <h4 className="text-xs font-semibold text-slate-700 mb-1.5">Recommended Pattern</h4>
                <pre className="p-3 rounded-lg bg-emerald-50/70 border border-emerald-200 text-xs font-mono text-emerald-950 overflow-x-auto whitespace-pre-wrap">
                  {selected.secureExample}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
