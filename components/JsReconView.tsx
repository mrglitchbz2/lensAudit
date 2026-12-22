'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  Braces,
  Code2,
  PackageSearch,
  Plus,
  Search,
  SlidersHorizontal,
  Trash2,
} from 'lucide-react';
import { formatByteSize } from '@/lib/largeFileScanner';
import type { CustomRule, ScanReport, Severity } from '@/lib/types';
import { CodeEditorPanel } from './CodeEditorPanel';

type ReconTab = 'viewer' | 'params' | 'libraries' | 'rules';

interface JsReconViewProps {
  report: ScanReport | null;
  customRules: CustomRule[];
  editorTarget?: { file: string; line: number; nonce: number } | null;
  onSaveCustomRules: (rules: CustomRule[]) => void;
  onRerunWithRules: () => void;
  onUpdateAssetContent: (assetId: string, newContent: string) => void;
  onNavigateOverview: () => void;
}

const RISK_STYLES: Record<string, string> = {
  high: 'text-orange-700 font-semibold',
  medium: 'text-amber-700 font-semibold',
  low: 'text-blue-700 font-semibold',
  info: 'text-slate-600 font-medium',
};

export function JsReconView({
  report,
  customRules,
  editorTarget,
  onSaveCustomRules,
  onRerunWithRules,
  onUpdateAssetContent,
  onNavigateOverview,
}: JsReconViewProps) {
  const [tab, setTab] = useState<ReconTab>('viewer');
  const [selectedAssetId, setSelectedAssetId] = useState<string>('');
  const [fileQuery, setFileQuery] = useState('');
  const [onlyWithBugs, setOnlyWithBugs] = useState(false);

  // Filters
  const [paramQuery, setParamQuery] = useState('');

  // Custom Rule Studio form state
  const [ruleName, setRuleName] = useState('');
  const [rulePattern, setRulePattern] = useState('');
  const [ruleSeverity, setRuleSeverity] = useState<Severity>('medium');
  const [ruleCategory, setRuleCategory] = useState('Internal Recon');
  const [ruleIsSecret, setRuleIsSecret] = useState(false);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [ruleTestInput, setRuleTestInput] = useState('');

  const assets = useMemo(() => report?.assets ?? [], [report]);

  // Honor cross-view jump from Findings -> Open in Code Editor
  useEffect(() => {
    if (!editorTarget || !report) return;
    const match = report.assets.find((a) => a.name === editorTarget.file);
    if (!match) return;
    const id = window.setTimeout(() => {
      setTab('viewer');
      setSelectedAssetId(match.id);
    }, 0);
    return () => window.clearTimeout(id);
  }, [editorTarget, report]);

  const filteredAssets = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    return assets.filter((asset) => {
      if (q && !`${asset.name} ${asset.kind} ${asset.discoveredFrom || ''}`.toLowerCase().includes(q)) {
        return false;
      }
      if (onlyWithBugs && report) {
        const count = report.findings.filter((f) => !f.suppressed && f.file === asset.name).length;
        if (count === 0) return false;
      }
      return true;
    });
  }, [assets, fileQuery, onlyWithBugs, report]);

  const activeAsset = useMemo(() => {
    if (assets.length === 0) return null;
    return assets.find((a) => a.id === selectedAssetId) ?? filteredAssets[0] ?? assets.find((a) => a.kind === 'javascript') ?? assets[0];
  }, [assets, filteredAssets, selectedAssetId]);

  const filteredParams = useMemo(() => {
    const list = report?.interestingParams ?? [];
    const q = paramQuery.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (p) =>
        p.name.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.sourceFile.toLowerCase().includes(q)
    );
  }, [report, paramQuery]);

  const ruleTestMatches = useMemo(() => {
    if (!rulePattern.trim() || !ruleTestInput.trim()) return null;
    try {
      const re = new RegExp(rulePattern, 'gi');
      const found = ruleTestInput.match(re);
      return { ok: true, count: found ? found.length : 0 };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Invalid regex' };
    }
  }, [rulePattern, ruleTestInput]);

  if (!report) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-12 text-center">
        <h2 className="font-display text-lg font-semibold text-slate-900">No Active Scan for JS Recon</h2>
        <p className="text-sm text-slate-600 mt-1 max-w-md mx-auto">
          Run a scan or load a sample bundle on the Overview page to inspect beautified scripts, query parameters, libraries, and custom rules.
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

  const handleAddRule = (e: React.FormEvent) => {
    e.preventDefault();
    setRuleError(null);
    if (!ruleName.trim() || !rulePattern.trim()) {
      setRuleError('Provide both a rule name and a regular expression pattern.');
      return;
    }
    try {
      new RegExp(rulePattern.trim(), 'gi');
    } catch {
      setRuleError('Regular expression syntax is invalid.');
      return;
    }
    const next: CustomRule[] = [
      ...customRules,
      {
        id: `cr-${Date.now()}`,
        name: ruleName.trim(),
        pattern: rulePattern.trim(),
        flags: 'gi',
        severity: ruleSeverity,
        category: ruleCategory.trim() || 'Custom Rule',
        isSecret: ruleIsSecret,
        enabled: true,
      },
    ];
    onSaveCustomRules(next);
    setRuleName('');
    setRulePattern('');
    setRuleIsSecret(false);
  };

  const handleExportRules = () => {
    const blob = new Blob([JSON.stringify(customRules, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'lensaudit-custom-rules.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const paramsList = report.interestingParams ?? [];
  const libsList = report.libraries ?? [];
  const depHints = report.dependencyHints ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            JS Recon Studio
          </h2>
          <p className="text-sm text-slate-600 mt-1">
            Inspect beautified scripts, security-relevant parameters, fingerprinted libraries, offline supply-chain hygiene, and custom passive rules.
          </p>
        </div>

        <div
          className="inline-flex flex-wrap items-center p-1 bg-slate-200/60 rounded-lg shrink-0 gap-0.5"
          role="tablist"
          aria-label="JS Recon tools"
        >
          {(
            [
              ['viewer', `Scripts (${assets.length})`, Code2],
              ['params', `Parameters (${paramsList.length})`, Braces],
              ['libraries', `Libraries (${libsList.length})`, PackageSearch],
              ['rules', `Rules (${customRules.length})`, SlidersHorizontal],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                tab === id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Tab 1: Script Inventory & Lightweight Code Editor */}
      {tab === 'viewer' && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-12">
          <div className="lg:col-span-4 xl:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50/60 max-h-[650px] flex flex-col">
            <div className="p-3 border-b border-slate-200 space-y-2">
              <div className="text-xs font-semibold text-slate-700 flex items-center justify-between">
                <span>Asset Tree ({filteredAssets.length})</span>
                <label className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-600 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={onlyWithBugs}
                    onChange={(e) => setOnlyWithBugs(e.target.checked)}
                    className="h-3 w-3 rounded border-slate-300 text-blue-700"
                  />
                  With bugs
                </label>
              </div>
              <input
                type="text"
                value={fileQuery}
                onChange={(e) => setFileQuery(e.target.value)}
                placeholder="Filter .js, .ts, .xml, .env..."
                className="w-full h-8 px-2.5 rounded-md border border-slate-300 bg-white text-xs text-slate-900 placeholder:text-slate-400"
              />
            </div>

            <div className="divide-y divide-slate-100 overflow-y-auto flex-1">
              {filteredAssets.map((asset) => {
                const isSelected = activeAsset?.id === asset.id;
                const issueCount = report.findings.filter((f) => !f.suppressed && f.file === asset.name).length;
                return (
                  <button
                    key={asset.id}
                    type="button"
                    onClick={() => setSelectedAssetId(asset.id)}
                    className={`w-full px-3.5 py-2.5 text-left transition-colors ${
                      isSelected ? 'bg-white text-blue-700 border-l-2 border-l-blue-700' : 'text-slate-700 hover:bg-white/80'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold truncate">{asset.name}</span>
                      {issueCount > 0 ? (
                        <span className="font-mono text-[11px] font-semibold text-orange-700 tabular-nums shrink-0">
                          {issueCount}
                        </span>
                      ) : null}
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums flex flex-wrap items-center gap-1.5">
                      <span>{asset.kind}</span>
                      <span>·</span>
                      <span>{formatByteSize(asset.sizeBytes)}</span>
                      {asset.depth !== undefined ? (
                        <span className="text-blue-700">L{asset.depth}</span>
                      ) : null}
                      {asset.origin === 'sourcemap-recovered' ? <span>· recovered</span> : null}
                      {asset.truncated ? <span className="text-amber-700 font-semibold">· partial</span> : null}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="lg:col-span-8 xl:col-span-9 min-w-0">
            {activeAsset ? (
              <CodeEditorPanel
                asset={activeAsset}
                findings={report.findings}
                focusLine={editorTarget?.file === activeAsset.name ? editorTarget.line : undefined}
                onSaveAndRerun={onUpdateAssetContent}
              />
            ) : (
              <p className="p-8 text-sm text-slate-500">Select a file from the asset tree to preview or edit.</p>
            )}
          </div>
        </section>
      )}

      {/* Tab 2: Interesting Parameters */}
      {tab === 'params' && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative max-w-sm flex-1">
              <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="text"
                value={paramQuery}
                onChange={(e) => setParamQuery(e.target.value)}
                placeholder="Filter parameter name, category, or file..."
                className="w-full h-9 pl-9 pr-3 rounded-lg border border-slate-300 text-sm focus:border-blue-600 outline-none"
              />
            </div>
            <span className="text-xs text-slate-500 tabular-nums">
              {filteredParams.length} security-relevant parameter{filteredParams.length === 1 ? '' : 's'}
            </span>
          </div>

          {filteredParams.length === 0 ? (
            <p className="p-8 text-center text-sm text-slate-600">
              No interesting query/body/route parameters matched in this bundle.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Parameter</th>
                    <th className="text-left px-4 py-2.5">Risk</th>
                    <th className="text-left px-4 py-2.5">Category</th>
                    <th className="text-left px-4 py-2.5">Location</th>
                    <th className="text-left px-5 py-2.5">Review Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filteredParams.map((p) => (
                    <tr key={p.id} className="hover:bg-slate-50">
                      <td className="px-5 py-2.5 font-mono text-xs font-semibold text-slate-900">
                        {p.name}
                      </td>
                      <td className={`px-4 py-2.5 text-xs uppercase ${RISK_STYLES[p.risk]}`}>
                        {p.risk}
                      </td>
                      <td className="px-4 py-2.5 text-xs text-slate-700 whitespace-nowrap">
                        {p.category}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-xs text-slate-500 whitespace-nowrap">
                        {p.sourceFile}:{p.line}
                      </td>
                      <td className="px-5 py-2.5 text-xs text-slate-600">
                        {p.note}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Tab 3: Libraries & Offline Supply Chain Hygiene */}
      {tab === 'libraries' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900">
                Detected JS &amp; Web3 Libraries ({libsList.length})
              </h3>
              <span className="text-xs text-slate-500">Offline version &amp; advisory fingerprinting</span>
            </div>
            {libsList.length === 0 ? (
              <p className="p-8 text-center text-sm text-slate-600">No known libraries fingerprinted in this scan.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                      <th className="text-left px-5 py-2.5">Library</th>
                      <th className="text-left px-4 py-2.5">Version</th>
                      <th className="text-left px-4 py-2.5">Method</th>
                      <th className="text-left px-4 py-2.5">Source</th>
                      <th className="text-left px-5 py-2.5">Advisory</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {libsList.map((lib) => (
                      <tr key={lib.id} className="hover:bg-slate-50">
                        <td className="px-5 py-2.5 text-xs font-semibold text-slate-900">{lib.name}</td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-700">{lib.version || 'inferred'}</td>
                        <td className="px-4 py-2.5 text-xs text-slate-600">{lib.detectionMethod}</td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-500">{lib.sourceFile}</td>
                        <td className={`px-5 py-2.5 text-xs ${lib.advisory ? RISK_STYLES[lib.severity] : 'text-slate-400'}`}>
                          {lib.advisory || 'No offline advisory triggered'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <h3 className="font-display text-base font-semibold text-slate-900">
                Offline Dependency-Confusion Hygiene ({depHints.length})
              </h3>
              <span className="text-xs text-slate-500">Zero external npm registry requests sent</span>
            </div>
            {depHints.length === 0 ? (
              <p className="p-6 text-sm text-slate-600">
                No internal-looking package identifiers detected in uploaded <code>package.json</code> or source maps.
              </p>
            ) : (
              <div className="divide-y divide-slate-100">
                {depHints.map((hint) => (
                  <div key={hint.id} className="p-5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-900">{hint.packageName}</span>
                      <span className="font-mono text-xs text-slate-500">{hint.sourceFile}</span>
                    </div>
                    <p className="text-xs text-slate-600">{hint.reason}</p>
                    <p className="text-xs text-blue-800">{hint.recommendation}</p>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Tab 4: Custom Rule Studio */}
      {tab === 'rules' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <section className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <h3 className="font-display text-base font-semibold text-slate-900">Create Custom Passive Rule</h3>
            <form onSubmit={handleAddRule} className="space-y-3">
              <div>
                <label htmlFor="cr-name" className="block text-xs font-medium text-slate-600 mb-1">Rule Name</label>
                <input
                  id="cr-name"
                  type="text"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  placeholder="e.g., Internal staging host reference"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 text-sm text-slate-900"
                />
              </div>
              <div>
                <label htmlFor="cr-pattern" className="block text-xs font-medium text-slate-600 mb-1">Regex Pattern</label>
                <input
                  id="cr-pattern"
                  type="text"
                  value={rulePattern}
                  onChange={(e) => setRulePattern(e.target.value)}
                  placeholder="e.g., staging-admin\\.[a-z0-9.-]+"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 text-xs font-mono text-slate-900"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="cr-sev" className="block text-xs font-medium text-slate-600 mb-1">Severity</label>
                  <select
                    id="cr-sev"
                    value={ruleSeverity}
                    onChange={(e) => setRuleSeverity(e.target.value as Severity)}
                    className="w-full h-9 px-2.5 rounded-lg border border-slate-300 text-xs bg-white text-slate-900"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="cr-cat" className="block text-xs font-medium text-slate-600 mb-1">Category</label>
                  <input
                    id="cr-cat"
                    type="text"
                    value={ruleCategory}
                    onChange={(e) => setRuleCategory(e.target.value)}
                    className="w-full h-9 px-3 rounded-lg border border-slate-300 text-xs text-slate-900"
                  />
                </div>
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ruleIsSecret}
                  onChange={(e) => setRuleIsSecret(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-700"
                />
                Mask matched value &amp; calculate Shannon entropy (secret rule)
              </label>
              <div>
                <label htmlFor="cr-test" className="block text-xs font-medium text-slate-500 mb-1">Quick Test Snippet (optional)</label>
                <textarea
                  id="cr-test"
                  rows={2}
                  value={ruleTestInput}
                  onChange={(e) => setRuleTestInput(e.target.value)}
                  placeholder="Paste sample text to verify regex match count..."
                  className="w-full p-2.5 rounded-lg border border-slate-200 text-xs font-mono text-slate-800"
                />
                {ruleTestMatches ? (
                  <p className={`text-xs mt-1 ${ruleTestMatches.ok ? 'text-emerald-700' : 'text-red-700'}`}>
                    {ruleTestMatches.ok ? `Matches: ${ruleTestMatches.count}` : `Invalid regex: ${ruleTestMatches.error}`}
                  </p>
                ) : null}
              </div>
              {ruleError ? (
                <p role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2">
                  {ruleError}
                </p>
              ) : null}
              <button
                type="submit"
                className="w-full h-9 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 inline-flex items-center justify-center gap-1.5"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Save Rule
              </button>
            </form>
          </section>

          <section className="lg:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
            <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-display text-base font-semibold text-slate-900">
                Active Custom Rules ({customRules.length})
              </h3>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleExportRules}
                  disabled={customRules.length === 0}
                  className="px-3 py-1.5 rounded-md border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  Export JSON
                </button>
                <button
                  type="button"
                  onClick={onRerunWithRules}
                  className="px-3 py-1.5 rounded-md bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800"
                >
                  Re-run on Active Scan
                </button>
              </div>
            </div>

            {customRules.length === 0 ? (
              <p className="p-8 text-center text-sm text-slate-500">
                No custom organization rules defined yet. Add a regex rule on the left to extend passive detection.
              </p>
            ) : (
              <div className="divide-y divide-slate-100">
                {customRules.map((rule) => (
                  <div key={rule.id} className="px-5 py-3 flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          onChange={() =>
                            onSaveCustomRules(
                              customRules.map((r) => (r.id === rule.id ? { ...r, enabled: !r.enabled } : r))
                            )
                          }
                          aria-label={`Toggle rule ${rule.name}`}
                          className="h-3.5 w-3.5 rounded border-slate-300 text-blue-700"
                        />
                        <span className="text-xs font-semibold text-slate-900 truncate">{rule.name}</span>
                        <span className="text-[11px] uppercase font-mono text-slate-500">{rule.severity}</span>
                      </div>
                      <p className="font-mono text-xs text-slate-600 mt-1 break-all">/{rule.pattern}/{rule.flags || 'gi'}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onSaveCustomRules(customRules.filter((r) => r.id !== rule.id))}
                      aria-label={`Delete rule ${rule.name}`}
                      className="p-1.5 text-slate-400 hover:text-red-700 rounded"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
