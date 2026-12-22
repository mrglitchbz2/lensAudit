'use client';

import { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import {
  Code2,
  Download,
  FileBarChart2,
  FolderSearch,
  GitCompareArrows,
  LayoutDashboard,
  ListChecks,
  Menu,
  Puzzle,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { analyzeAssets } from '@/lib/analyzer';
import { buildExtensionZip } from '@/lib/extensionBuilder';
import { SAMPLE_BUNDLES } from '@/lib/sampleBundles';
import { loadReportsFromStorage, saveReportsToStorage } from '@/lib/storage';
import type { CustomRule, ScanReport, TriageStatus } from '@/lib/types';
import { AssetsView } from './AssetsView';
import { CompareView } from './CompareView';
import { CoverageView } from './CoverageView';
import { ExtensionView } from './ExtensionView';
import { FindingsView } from './FindingsView';
import { JsReconView } from './JsReconView';
import { OverviewView } from './OverviewView';
import { ReportsView } from './ReportsView';
import { VerificationView } from './VerificationView';

type NavTab =
  | 'overview'
  | 'findings'
  | 'assets'
  | 'recon'
  | 'diff'
  | 'verify'
  | 'coverage'
  | 'extension'
  | 'reports';

const RULES_STORAGE_KEY = 'lensaudit_custom_rules_v1';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'findings', label: 'Findings', icon: ShieldAlert },
  { id: 'assets', label: 'Assets & Paths', icon: FolderSearch },
  { id: 'recon', label: 'JS Recon Studio', icon: Code2 },
  { id: 'diff', label: 'Scan Diff', icon: GitCompareArrows },
  { id: 'verify', label: 'Live & Auth Lab', icon: ShieldCheck },
  { id: 'coverage', label: 'Coverage Matrix', icon: ListChecks },
  { id: 'extension', label: 'Chrome Extension', icon: Puzzle },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
];

const VIEW_TITLES: Record<NavTab, string> = {
  overview: 'Overview',
  findings: 'Findings',
  assets: 'Assets & Paths',
  recon: 'JS Recon Studio',
  diff: 'Scan Diff',
  verify: 'Live & Auth Lab',
  coverage: 'Coverage Matrix',
  extension: 'Chrome Extension',
  reports: 'Reports',
};

function createInitialSampleReport(): ScanReport {
  const sample = SAMPLE_BUNDLES[0];
  return analyzeAssets({
    targetName: sample.targetName,
    targetUrl: sample.targetUrl,
    sourceMode: 'sample',
    assets: sample.assets,
    responseHeaders: sample.responseHeaders,
    notes: 'Synthetic Web3 sample bundle loaded locally for immediate review.',
  });
}

export function AuditWorkbench() {
  const [activeTab, setActiveTab] = useState<NavTab>('overview');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [history, setHistory] = useState<ScanReport[]>([]);
  const [activeReportId, setActiveReportId] = useState<string | null>(null);
  const [coverageFilter, setCoverageFilter] = useState<string | null>(null);
  const [downloadingExt, setDownloadingExt] = useState(false);
  const [customRules, setCustomRules] = useState<CustomRule[]>([]);
  const [editorTarget, setEditorTarget] = useState<{ file: string; line: number; nonce: number } | null>(null);
  const [hasSwitchedTab, setHasSwitchedTab] = useState(false);

  // Hydrate saved scans from IndexedDB (supports multi-MB bundles) & custom rules from localStorage
  useEffect(() => {
    let active = true;
    const init = async () => {
      try {
        const rawRules = localStorage.getItem(RULES_STORAGE_KEY);
        if (rawRules) {
          const parsedRules = JSON.parse(rawRules) as CustomRule[];
          if (active && Array.isArray(parsedRules)) setCustomRules(parsedRules);
        }
      } catch {
        // Ignore storage read errors
      }
      const saved = await loadReportsFromStorage();
      if (!active) return;
      if (saved.length > 0) {
        setHistory(saved);
        setActiveReportId(saved[0].id);
        return;
      }
      const seed = createInitialSampleReport();
      setHistory([seed]);
      setActiveReportId(seed.id);
    };
    void init();
    return () => {
      active = false;
    };
  }, []);

  const persistHistory = (next: ScanReport[]) => {
    setHistory(next);
    void saveReportsToStorage(next);
  };

  const activeReport = useMemo(
    () => history.find((r) => r.id === activeReportId) ?? history[0] ?? null,
    [history, activeReportId]
  );

  const handleReportCreated = (report: ScanReport) => {
    const next = [report, ...history];
    persistHistory(next);
    setActiveReportId(report.id);
    setCoverageFilter(null);
  };

  const handleSelectReport = (reportId: string) => {
    setActiveReportId(reportId);
    setCoverageFilter(null);
  };

  const handleDeleteReport = (reportId: string) => {
    const next = history.filter((r) => r.id !== reportId);
    persistHistory(next);
    if (activeReportId === reportId) {
      setActiveReportId(next[0]?.id ?? null);
    }
  };

  const handleUpdateFindingStatus = (findingId: string, status: TriageStatus) => {
    if (!activeReport) return;
    const next = history.map((r) => {
      if (r.id !== activeReport.id) return r;
      return {
        ...r,
        findings: r.findings.map((f) => (f.id === findingId ? { ...f, status } : f)),
      };
    });
    persistHistory(next);
  };

  const handleToggleChecklistItem = (key: string) => {
    if (!activeReport) return;
    const next = history.map((r) => {
      if (r.id !== activeReport.id) return r;
      return {
        ...r,
        checklistState: {
          ...r.checklistState,
          [key]: !r.checklistState[key],
        },
      };
    });
    persistHistory(next);
  };

  const handleSaveCustomRules = (rules: CustomRule[]) => {
    setCustomRules(rules);
    try {
      localStorage.setItem(RULES_STORAGE_KEY, JSON.stringify(rules));
    } catch {
      // Ignore storage quota errors
    }
  };

  const handleRerunWithRules = () => {
    if (!activeReport) return;
    const responseHeaders: Record<string, string> = {};
    for (const h of activeReport.headerAudit) {
      if (h.present && h.value) responseHeaders[h.header.toLowerCase()] = h.value;
    }
    const updated = analyzeAssets({
      targetName: activeReport.targetName,
      targetUrl: activeReport.targetUrl,
      sourceMode: activeReport.sourceMode,
      assets: activeReport.assets.filter((a) => a.origin !== 'sourcemap-recovered'),
      responseHeaders,
      customRules,
      notes: activeReport.notes,
      scanTelemetry: activeReport.scanTelemetry,
    });
    const next = history.map((r) => (r.id === activeReport.id ? { ...updated, id: activeReport.id, checklistState: activeReport.checklistState } : r));
    persistHistory(next);
  };

  const handleUpdateAssetContent = (assetId: string, newContent: string) => {
    if (!activeReport) return;
    const responseHeaders: Record<string, string> = {};
    for (const h of activeReport.headerAudit) {
      if (h.present && h.value) responseHeaders[h.header.toLowerCase()] = h.value;
    }
    const updatedAssets = activeReport.assets
      .filter((a) => a.origin !== 'sourcemap-recovered')
      .map((a) =>
        a.id === assetId
          ? {
              ...a,
              content: newContent,
              sizeBytes: new TextEncoder().encode(newContent).byteLength,
              truncated: false,
            }
          : a
      );
    const updated = analyzeAssets({
      targetName: activeReport.targetName,
      targetUrl: activeReport.targetUrl,
      sourceMode: activeReport.sourceMode,
      assets: updatedAssets,
      responseHeaders,
      customRules,
      notes: activeReport.notes,
      scanTelemetry: activeReport.scanTelemetry,
    });
    const next = history.map((r) =>
      r.id === activeReport.id
        ? { ...updated, id: activeReport.id, checklistState: activeReport.checklistState }
        : r
    );
    persistHistory(next);
  };

  const handleInspectInEditor = (file: string, line: number) => {
    setHasSwitchedTab(true);
    setEditorTarget({ file, line, nonce: Date.now() });
    setActiveTab('recon');
  };

  const handleOpenFindingsForCoverage = (coverageId: string) => {
    setCoverageFilter(coverageId);
    setActiveTab('findings');
  };

  const handleQuickDownloadExt = async () => {
    setDownloadingExt(true);
    try {
      const blob = await buildExtensionZip();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'lensaudit-extension-mv3.zip';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } finally {
      setDownloadingExt(false);
    }
  };

  const navigate = (tab: NavTab) => {
    if (tab !== activeTab) setHasSwitchedTab(true);
    setActiveTab(tab);
    setMobileNavOpen(false);
    if (tab !== 'findings') {
      setCoverageFilter(null);
    }
  };

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop Sidebar */}
      <aside className="no-print hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        <div className="h-16 px-6 flex items-center border-b border-slate-200">
          <button
            type="button"
            onClick={() => navigate('overview')}
            className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            LensAudit
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1" aria-label="Workspace navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            const count =
              item.id === 'findings' && activeReport
                ? activeReport.summary.totalFindings
                : item.id === 'assets' && activeReport
                  ? activeReport.summary.endpointsFound
                  : null;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full px-3 py-2.5 rounded-lg text-sm font-medium flex items-center justify-between gap-2 transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 text-blue-800'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <span className="inline-flex items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  {item.label}
                </span>
                {count !== null && (
                  <span
                    className={`font-mono text-xs tabular-nums ${
                      active ? 'text-blue-700 font-semibold' : 'text-slate-400'
                    }`}
                  >
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">Passive Analysis Mode</p>
          <p className="leading-relaxed">
            Analyzes HTML, CSS, JS, JSON, Solidity, and response headers locally without active exploitation payloads.
          </p>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen && (
        <div
          className="no-print fixed inset-0 z-50 lg:hidden flex bg-slate-900/40"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
          onClick={() => setMobileNavOpen(false)}
        >
          <div
            className="w-64 bg-white h-full border-r border-slate-200 flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200">
              <span className="font-display text-base font-bold text-slate-900">LensAudit</span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation menu"
                className="p-1.5 text-slate-500 hover:text-slate-900"
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <nav className="p-3 space-y-1" aria-label="Mobile workspace links">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => navigate(item.id)}
                    className={`w-full px-3 py-2.5 rounded-lg text-sm font-medium flex items-center gap-2.5 whitespace-nowrap ${
                      active ? 'bg-blue-50 text-blue-800' : 'text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
          </div>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0 overflow-x-clip">
        {/* Top Bar */}
        <header className="no-print h-16 px-4 sm:px-6 lg:px-8 bg-white border-b border-slate-200 flex items-center justify-between gap-3 sticky top-0 z-30">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-1">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 shrink-0 text-slate-600 hover:text-slate-900 rounded-lg"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <div className="flex items-center gap-1.5 sm:gap-2 text-sm min-w-0">
              <span className="font-display font-bold text-slate-900 lg:hidden whitespace-nowrap shrink-0">
                LensAudit
              </span>
              <span className="text-slate-300 lg:hidden shrink-0" aria-hidden="true">
                /
              </span>
              <span className="font-medium text-slate-900 truncate min-w-0">
                {VIEW_TITLES[activeTab]}
              </span>
              {activeReport && (
                <>
                  <span className="hidden sm:inline text-slate-300 shrink-0" aria-hidden="true">
                    /
                  </span>
                  <span className="hidden sm:inline text-xs text-slate-500 truncate max-w-[260px]">
                    {activeReport.targetName}
                  </span>
                </>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={handleQuickDownloadExt}
            disabled={downloadingExt}
            className="h-9 px-4 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-60 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">
              {downloadingExt ? 'Packaging...' : 'Download Extension'}
            </span>
            <span className="sm:hidden">Extension</span>
          </button>
        </header>

        {/* Active View */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1400px] w-full mx-auto">
          <motion.div
            key={activeTab}
            initial={hasSwitchedTab ? { opacity: 0, y: 6 } : false}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
          >
            {activeTab === 'overview' && (
              <OverviewView
                activeReport={activeReport}
                history={history}
                onReportCreated={handleReportCreated}
                onSelectReport={handleSelectReport}
                onDeleteReport={handleDeleteReport}
                onNavigate={navigate}
              />
            )}
            {activeTab === 'findings' && (
              <FindingsView
                report={activeReport}
                initialCoverageFilter={coverageFilter}
                onClearCoverageFilter={() => setCoverageFilter(null)}
                onUpdateFindingStatus={handleUpdateFindingStatus}
                onOpenInEditor={handleInspectInEditor}
                onNavigateOverview={() => navigate('overview')}
              />
            )}
            {activeTab === 'assets' && (
              <AssetsView
                report={activeReport}
                onNavigateOverview={() => navigate('overview')}
              />
            )}
            {activeTab === 'recon' && (
              <JsReconView
                report={activeReport}
                customRules={customRules}
                editorTarget={editorTarget}
                onSaveCustomRules={handleSaveCustomRules}
                onRerunWithRules={handleRerunWithRules}
                onUpdateAssetContent={handleUpdateAssetContent}
                onNavigateOverview={() => navigate('overview')}
              />
            )}
            {activeTab === 'diff' && (
              <CompareView
                history={history}
                onNavigateOverview={() => navigate('overview')}
              />
            )}
            {activeTab === 'verify' && <VerificationView />}
            {activeTab === 'coverage' && (
              <CoverageView
                report={activeReport}
                onToggleChecklistItem={handleToggleChecklistItem}
                onOpenFindingsForCoverage={handleOpenFindingsForCoverage}
              />
            )}
            {activeTab === 'extension' && <ExtensionView />}
            {activeTab === 'reports' && (
              <ReportsView
                report={activeReport}
                onNavigateOverview={() => navigate('overview')}
              />
            )}
          </motion.div>
        </main>
      </div>
    </div>
  );
}
