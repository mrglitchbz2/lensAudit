'use client';

import { useRef, useState } from 'react';
import {
  ArrowRight,
  Clock,
  FileCode2,
  Globe,
  Loader2,
  Trash2,
  Upload,
} from 'lucide-react';
import { analyzeAssets, detectAssetKind } from '@/lib/analyzer';
import { SAMPLE_BUNDLES, type SampleBundle } from '@/lib/sampleBundles';
import type { AnalyzedAsset, ScanReport } from '@/lib/types';
import { SeverityLabel } from './SeverityLabel';

type InputMode = 'url' | 'upload' | 'paste';

interface OverviewViewProps {
  activeReport: ScanReport | null;
  history: ScanReport[];
  onReportCreated: (report: ScanReport) => void;
  onSelectReport: (reportId: string) => void;
  onDeleteReport: (reportId: string) => void;
  onNavigate: (tab: 'overview' | 'findings' | 'assets' | 'recon' | 'diff' | 'verify' | 'coverage' | 'extension' | 'reports') => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function OverviewView({
  activeReport,
  history,
  onReportCreated,
  onSelectReport,
  onDeleteReport,
  onNavigate,
}: OverviewViewProps) {
  const [inputMode, setInputMode] = useState<InputMode>('url');
  const [urlInput, setUrlInput] = useState('');
  const [includeSourceMaps, setIncludeSourceMaps] = useState(true);
  const [crawlDepth, setCrawlDepth] = useState<number>(2);
  const [pasteFileName, setPasteFileName] = useState('app.js');
  const [pasteContent, setPasteContent] = useState('');
  const [loading, setLoading] = useState(false);
  const [progressText, setProgressText] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [uploadedFiles, setUploadedFiles] = useState<File[]>([]);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const handleUrlScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setErrorMsg('Enter a public website URL to inspect.');
      return;
    }
    setLoading(true);
    setProgressText(`Recursively crawling (depth ${crawlDepth})...`);
    try {
      const res = await fetch('/api/scan-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed, includeSourceMaps, crawlDepth }),
      });
      const data = await res.json();
      if (!res.ok || !data?.report) {
        setErrorMsg(data?.error || 'Could not inspect this URL.');
        return;
      }
      onReportCreated(data.report as ScanReport);
      setUrlInput('');
    } catch {
      setErrorMsg('Network error while contacting the audit route.');
    } finally {
      setLoading(false);
      setProgressText(null);
    }
  };

  const handleFileSelection = (files: FileList | null) => {
    if (!files) return;
    setErrorMsg(null);
    const list = Array.from(files).slice(0, 60);
    setUploadedFiles(list);
  };

  const handleUploadAnalyze = async () => {
    if (uploadedFiles.length === 0) {
      setErrorMsg('Select one or more HTML, CSS, JS, TS, JSON, XML, Solidity, or config files first.');
      return;
    }
    setErrorMsg(null);
    setLoading(true);
    try {
      const MAX_SINGLE_BYTES = 25_000_000; // 25 MB per file
      const MAX_BUNDLE_BYTES = 100_000_000; // 100 MB total
      const assets: AnalyzedAsset[] = [];
      let totalBytes = 0;
      let skippedOversize = 0;

      for (const [idx, file] of uploadedFiles.entries()) {
        if (file.size > MAX_SINGLE_BYTES || totalBytes + file.size > MAX_BUNDLE_BYTES) {
          skippedOversize++;
          continue;
        }
        setProgressText(`Loading ${idx + 1}/${uploadedFiles.length}: ${file.name} (${formatBytes(file.size)})`);
        const text = await file.text();
        const relativeName = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
        totalBytes += file.size;
        assets.push({
          id: `up-${idx}-${Date.now()}`,
          name: relativeName,
          kind: detectAssetKind(relativeName, file.type),
          sizeBytes: file.size,
          content: text,
          origin: 'uploaded',
          contentType: file.type,
          depth: 0,
          discoveredFrom: 'local-upload',
          truncated: false,
        });
      }
      if (assets.length === 0) {
        setErrorMsg('No supported files under 25 MB each (100 MB total) were selected.');
        return;
      }
      setProgressText(`Analyzing ${assets.length} files (${formatBytes(totalBytes)})...`);
      await new Promise((resolve) => window.setTimeout(resolve, 16));
      const report = analyzeAssets({
        targetName:
          assets.length === 1 ? assets[0].name : `${assets[0].name} + ${assets.length - 1} files`,
        sourceMode: 'upload',
        assets,
        scanTelemetry: {
          bytesFetched: totalBytes,
          urlsDiscovered: uploadedFiles.length,
          urlsFetched: assets.length,
          maxDepthReached: 0,
          truncatedFiles: 0,
          skippedCount: skippedOversize,
          engineNote: 'Local full-file chunked analysis (supports up to 25 MB/file, 100 MB total).',
        },
      });
      onReportCreated(report);
      setUploadedFiles([]);
    } catch {
      setErrorMsg('Failed to read the selected files.');
    } finally {
      setLoading(false);
      setProgressText(null);
    }
  };

  const handlePasteAnalyze = (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!pasteContent.trim()) {
      setErrorMsg('Paste HTML, CSS, JavaScript, JSON, Solidity, or configuration content to analyze.');
      return;
    }
    const name = pasteFileName.trim() || 'snippet.js';
    const report = analyzeAssets({
      targetName: name,
      sourceMode: 'paste',
      assets: [
        {
          id: `paste-${Date.now()}`,
          name,
          kind: detectAssetKind(name),
          sizeBytes: new TextEncoder().encode(pasteContent).byteLength,
          content: pasteContent,
          origin: 'pasted',
        },
      ],
    });
    onReportCreated(report);
  };

  const handleSampleRun = (bundle: SampleBundle) => {
    setErrorMsg(null);
    const report = analyzeAssets({
      targetName: bundle.targetName,
      targetUrl: bundle.targetUrl,
      sourceMode: 'sample',
      assets: bundle.assets,
      responseHeaders: bundle.responseHeaders,
      notes: 'Synthetic asset bundle demonstrating Web2 & Web3 static detection capabilities.',
    });
    onReportCreated(report);
  };

  const totalFindings = activeReport?.summary.totalFindings ?? 0;
  const activeFindings = activeReport
    ? activeReport.findings.filter((f) => !f.suppressed)
    : [];

  return (
    <div className="space-y-8">
      {/* Audit Launcher Section */}
      <section className="bg-white border border-slate-200 rounded-xl p-4 sm:p-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 mb-6">
          <div>
            <h2 className="font-display text-xl sm:text-2xl font-semibold tracking-tight text-slate-900">
              Start a Passive Security Audit
            </h2>
            <p className="text-sm text-slate-600 mt-1 max-w-2xl">
              Inspect public pages, uploaded HTML/CSS/JS/Solidity files, or pasted bundles locally. No exploitation payloads, brute-forcing, or active endpoint probing are performed.
            </p>
          </div>
          <div
            className="grid grid-cols-3 sm:inline-flex items-center p-1 bg-slate-100 rounded-lg w-full sm:w-auto shrink-0"
            role="tablist"
            aria-label="Audit input mode"
          >
            {(
              [
                ['url', 'Live URL', Globe],
                ['upload', 'Upload Files', Upload],
                ['paste', 'Paste Code', FileCode2],
              ] as const
            ).map(([mode, label, Icon]) => (
              <button
                key={mode}
                type="button"
                role="tab"
                aria-selected={inputMode === mode}
                onClick={() => {
                  setInputMode(mode);
                  setErrorMsg(null);
                }}
                className={`inline-flex items-center justify-center gap-1 sm:gap-1.5 px-2 sm:px-3 py-1.5 text-[11px] sm:text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  inputMode === mode
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3.5 w-3.5 shrink-0 hidden sm:inline" aria-hidden="true" />
                {label}
              </button>
            ))}
          </div>
        </div>

        {inputMode === 'url' && (
          <form onSubmit={handleUrlScan} className="space-y-3">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="flex-1">
                <label htmlFor="target-url-input" className="sr-only">
                  Target public website URL
                </label>
                <input
                  id="target-url-input"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full h-11 px-4 rounded-lg border border-slate-300 bg-white text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-100 outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="h-11 px-5 rounded-lg bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800 disabled:opacity-60 transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
              >
                {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
                {loading ? 'Scanning...' : 'Run Passive Scan'}
              </button>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <label className="flex items-start gap-2 text-xs text-slate-700 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={includeSourceMaps}
                  onChange={(e) => setIncludeSourceMaps(e.target.checked)}
                  className="h-3.5 w-3.5 mt-0.5 shrink-0 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                />
                <span className="leading-relaxed">
                  Also fetch referenced same-origin source maps (<code className="font-mono">.map</code>) for recovery analysis
                </span>
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-700 shrink-0">
                <span>Recursion depth</span>
                <select
                  value={crawlDepth}
                  onChange={(e) => setCrawlDepth(Number(e.target.value))}
                  aria-label="Recursive crawl depth"
                  className="h-8 px-2 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-900"
                >
                  <option value={1}>Level 1 (HTML + linked)</option>
                  <option value={2}>Level 2 (JS inside JS)</option>
                  <option value={3}>Level 3 (Deep chunks)</option>
                </select>
              </label>
            </div>
            {progressText ? (
              <p className="text-xs font-medium text-blue-700">{progressText}</p>
            ) : null}
            <p className="text-xs text-slate-500">
              Recursive read-only BFS crawl of HTML (up to 10 MB), JS/TS chunks, CSS, XML, JSON, and config references (up to 12 MB/file, 40 MB budget, 40 files). Private IPs and local addresses are blocked. For authenticated SPAs or even larger local bundles, use the Chrome Extension v3.0 or Upload Files.
            </p>
          </form>
        )}

        {inputMode === 'upload' && (
          <div className="space-y-4">
            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                handleFileSelection(e.dataTransfer.files);
              }}
              className="border border-dashed border-slate-300 rounded-lg p-6 text-center bg-slate-50/60"
            >
              <Upload className="h-6 w-6 text-slate-400 mx-auto mb-2" aria-hidden="true" />
              <p className="text-sm font-medium text-slate-800">
                Drop web or smart-contract files here, or browse your computer
              </p>
              <p className="text-xs text-slate-500 mt-1">
                Supports HTML, CSS, SCSS, JS, TS, TSX, JSON, Source Maps (.map), Solidity (.sol), EVM Bytecode (.bin), HAR, XML, YAML, TOML, GraphQL, and .env files (up to 25 MB each, 100 MB total, 60 files — analyzed 100% locally).
              </p>
              <input
                ref={fileInputRef}
                type="file"
                multiple
                onChange={(e) => handleFileSelection(e.target.files)}
                className="sr-only"
                aria-label="Choose files to audit"
              />
              <input
                ref={folderInputRef}
                type="file"
                multiple
                onChange={(e) => handleFileSelection(e.target.files)}
                className="sr-only"
                aria-label="Choose folder to audit"
                {...({ webkitdirectory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
              />
              <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="px-4 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                >
                  Select Files
                </button>
                <button
                  type="button"
                  onClick={() => folderInputRef.current?.click()}
                  className="px-4 py-2 text-xs font-semibold rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
                >
                  Select Folder
                </button>
                <button
                  type="button"
                  onClick={handleUploadAnalyze}
                  disabled={loading || uploadedFiles.length === 0}
                  className="px-4 py-2 text-xs font-semibold rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  {loading ? 'Analyzing...' : `Analyze ${uploadedFiles.length > 0 ? `${uploadedFiles.length} File${uploadedFiles.length > 1 ? 's' : ''}` : 'Files'}`}
                </button>
              </div>
              {progressText ? (
                <p className="mt-3 text-xs font-medium text-blue-700">{progressText}</p>
              ) : null}
              {uploadedFiles.length > 0 && (
                <p className="mt-3 text-xs text-slate-600 font-mono truncate">
                  {uploadedFiles.map((f) => `${f.name} (${formatBytes(f.size)})`).join(' · ')}
                </p>
              )}
            </div>
          </div>
        )}

        {inputMode === 'paste' && (
          <form onSubmit={handlePasteAnalyze} className="space-y-3">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="sm:w-64">
                <label htmlFor="paste-filename" className="block text-xs font-medium text-slate-600 mb-1">
                  File Name (sets rule profile)
                </label>
                <input
                  id="paste-filename"
                  type="text"
                  value={pasteFileName}
                  onChange={(e) => setPasteFileName(e.target.value)}
                  placeholder="index.html, bundle.js, Vault.sol"
                  className="w-full h-9 px-3 rounded-lg border border-slate-300 text-sm font-mono text-slate-900"
                />
              </div>
            </div>
            <div>
              <label htmlFor="paste-code" className="block text-xs font-medium text-slate-600 mb-1">
                Asset Content
              </label>
              <textarea
                id="paste-code"
                rows={6}
                value={pasteContent}
                onChange={(e) => setPasteContent(e.target.value)}
                placeholder="Paste HTML, CSS, JavaScript, Source Map JSON, Solidity, EVM bytecode hex (0x6080...), or config content here..."
                className="w-full p-3 rounded-lg border border-slate-300 text-xs font-mono text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:ring-2 focus:ring-blue-100 outline-none"
              />
            </div>
            <div className="flex justify-end">
              <button
                type="submit"
                className="px-5 py-2.5 rounded-lg bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800 whitespace-nowrap"
              >
                Analyze Content
              </button>
            </div>
          </form>
        )}

        {errorMsg && (
          <div role="alert" className="mt-4 px-4 py-2.5 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
            {errorMsg}
          </div>
        )}

        {/* Quick Synthetic Sample Bundles */}
        <div className="mt-6 pt-5 border-t border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <p className="text-xs font-medium text-slate-500">
            Explore immediately with synthetic sample bundles:
          </p>
          <div className="flex flex-wrap items-center gap-2">
            {SAMPLE_BUNDLES.map((bundle) => (
              <button
                key={bundle.id}
                type="button"
                onClick={() => handleSampleRun(bundle)}
                className="px-3.5 py-2 text-xs font-semibold rounded-lg border border-slate-200 bg-slate-50 text-slate-800 hover:bg-slate-100 hover:border-slate-300 transition-colors whitespace-nowrap"
              >
                Load {bundle.label}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* Active Scan Summary */}
      {activeReport ? (
        <>
          {activeReport.scanTelemetry ? (
            <div className="bg-white border border-slate-200 rounded-xl px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
                <span className="font-semibold text-slate-900">
                  {activeReport.scanTelemetry.urlsFetched} files analyzed ({formatBytes(activeReport.scanTelemetry.bytesFetched)})
                </span>
                <span>·</span>
                <span>Depth reached: L{activeReport.scanTelemetry.maxDepthReached}</span>
                <span>·</span>
                <span>Discovered: {activeReport.scanTelemetry.urlsDiscovered} refs</span>
                {activeReport.scanTelemetry.truncatedFiles > 0 ? (
                  <span className="text-amber-700 font-semibold">
                    · {activeReport.scanTelemetry.truncatedFiles} truncated at cap
                  </span>
                ) : (
                  <span className="text-emerald-700 font-semibold">· Full byte coverage</span>
                )}
              </div>
              <span className="text-[11px] text-slate-500">{activeReport.scanTelemetry.engineNote}</span>
            </div>
          ) : null}
          <section aria-label="Active scan metrics" className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Total Findings</p>
              <p className="font-mono text-3xl font-semibold text-slate-900 tabular-nums mt-1">
                {activeReport.summary.totalFindings}
              </p>
              <p className="text-xs text-slate-500 mt-1 tabular-nums">
                {activeReport.summary.critical} critical · {activeReport.summary.high} high
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Files Analyzed</p>
              <p className="font-mono text-3xl font-semibold text-slate-900 tabular-nums mt-1">
                {activeReport.summary.filesAnalyzed}
              </p>
              <p className="text-xs text-slate-500 mt-1 tabular-nums">
                {formatBytes(activeReport.summary.totalBytes)} inspected
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Endpoints &amp; Paths</p>
              <p className="font-mono text-3xl font-semibold text-slate-900 tabular-nums mt-1">
                {activeReport.summary.endpointsFound}
              </p>
              <p className="text-xs text-slate-500 mt-1">API, GraphQL, WS &amp; RPC</p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4">
              <p className="text-xs font-medium text-slate-500">Third-Party Domains</p>
              <p className="font-mono text-3xl font-semibold text-slate-900 tabular-nums mt-1">
                {activeReport.summary.thirdPartyDomains}
              </p>
              <p className="text-xs text-slate-500 mt-1">External scripts &amp; hosts</p>
            </div>
            <div className="bg-white border border-slate-200 rounded-xl p-4 col-span-2 lg:col-span-1">
              <p className="text-xs font-medium text-slate-500">Sensitive Patterns</p>
              <p className="font-mono text-3xl font-semibold text-slate-900 tabular-nums mt-1">
                {activeReport.summary.sensitiveMatches}
              </p>
              <p className="text-xs text-slate-500 mt-1">Entropy-scored &amp; masked</p>
            </div>
          </section>

          {/* Compact Advanced Pipeline Summary Strip */}
          <section
            aria-label="Advanced analysis coverage"
            className="bg-white border border-slate-200 rounded-xl grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 sm:divide-x divide-slate-100"
          >
            <div className="px-4 py-3">
              <p className="text-[11px] font-medium text-slate-500">AST-Parsed Files</p>
              <p className="font-mono text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                {activeReport.summary.astAnalyzedFiles ?? 0}
              </p>
            </div>
            <div className="px-4 py-3">
              <p className="text-[11px] font-medium text-slate-500">Suppressed FPs</p>
              <p className="font-mono text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                {activeReport.summary.suppressedCount ?? 0}
              </p>
            </div>
            <div className="px-4 py-3">
              <p className="text-[11px] font-medium text-slate-500">Subdomains</p>
              <p className="font-mono text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                {activeReport.summary.subdomainsFound ?? 0}
              </p>
            </div>
            <div className="px-4 py-3">
              <p className="text-[11px] font-medium text-slate-500">Next.js Routes</p>
              <p className="font-mono text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                {activeReport.summary.nextRoutesFound ?? 0}
              </p>
            </div>
            <div className="px-4 py-3">
              <p className="text-[11px] font-medium text-slate-500">HTTP Requests</p>
              <p className="font-mono text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                {activeReport.summary.reconstructedRequests ?? 0}
              </p>
            </div>
            <div className="px-4 py-3">
              <p className="text-[11px] font-medium text-slate-500">Maps / Bytecode</p>
              <p className="font-mono text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                {activeReport.summary.sourceMapsFound ?? 0} / {activeReport.summary.bytecodeArtifacts ?? 0}
              </p>
            </div>
          </section>

          {/* Severity Distribution + Top Findings */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <section className="min-w-0 bg-white border border-slate-200 rounded-xl p-5 sm:p-6 lg:col-span-1">
              <div className="flex items-center justify-between mb-4">
                <h3 className="font-display text-base font-semibold text-slate-900">
                  Severity Distribution
                </h3>
                <span className="text-xs text-slate-500 tabular-nums">{totalFindings} total</span>
              </div>
              <div className="space-y-3.5">
                {(
                  [
                    ['critical', 'Critical', activeReport.summary.critical, 'bg-red-600'],
                    ['high', 'High', activeReport.summary.high, 'bg-orange-600'],
                    ['medium', 'Medium', activeReport.summary.medium, 'bg-amber-500'],
                    ['low', 'Low', activeReport.summary.low, 'bg-blue-600'],
                    ['info', 'Info', activeReport.summary.info, 'bg-slate-400'],
                  ] as const
                ).map(([key, label, count, barClass]) => {
                  const pct = totalFindings > 0 ? Math.round((count / totalFindings) * 100) : 0;
                  return (
                    <div key={key}>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="font-medium text-slate-700">{label}</span>
                        <span className="font-mono text-slate-600 tabular-nums">
                          {count} ({pct}%)
                        </span>
                      </div>
                      <div className="h-2 w-full bg-slate-100 rounded-full overflow-hidden">
                        <div className={`h-full rounded-full ${barClass}`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
              <div className="mt-6 space-y-2">
                <button
                  type="button"
                  onClick={() => onNavigate('verify')}
                  className="w-full py-2 px-3 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 inline-flex items-center justify-center gap-1.5"
                >
                  Open Live &amp; Auth Lab
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('coverage')}
                  className="w-full py-2 px-3 rounded-lg border border-slate-200 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center justify-center gap-1.5"
                >
                  Open Web2 &amp; Web3 Checklist
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </section>

            <section className="min-w-0 bg-white border border-slate-200 rounded-xl p-5 sm:p-6 lg:col-span-2">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-4">
                <div className="min-w-0">
                  <h3 className="font-display text-base font-semibold text-slate-900">
                    Priority Findings
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5 truncate">
                    {activeReport.targetName}
                    {activeReport.targetUrl ? ` · ${activeReport.targetUrl}` : ''}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('findings')}
                  className="text-xs font-semibold text-blue-700 hover:text-blue-800 inline-flex items-center gap-1 whitespace-nowrap shrink-0 self-start sm:self-auto"
                >
                  View all findings
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
              {activeFindings.length === 0 ? (
                <p className="text-sm text-slate-600 py-8 text-center">
                  No active static findings matched in this audit.
                  {(activeReport.summary.suppressedCount ?? 0) > 0
                    ? ` ${activeReport.summary.suppressedCount} lower-confidence matches were suppressed.`
                    : ' Review the Coverage Matrix for server-side manual checks.'}
                </p>
              ) : (
                <div className="divide-y divide-slate-100">
                  {activeFindings.slice(0, 6).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => onNavigate('findings')}
                      className="w-full py-3 flex flex-col sm:flex-row sm:items-start justify-between gap-1.5 sm:gap-4 text-left hover:bg-slate-50/70 px-2 -mx-2 rounded-lg transition-colors"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <SeverityLabel severity={f.severity} />
                          <span className="text-xs text-slate-500 font-mono truncate">
                            {f.file}:{f.line}
                          </span>
                          {f.analysisEngine ? (
                            <span className="text-[11px] uppercase tracking-wide font-mono text-slate-400 shrink-0">
                              {f.analysisEngine}
                            </span>
                          ) : null}
                        </div>
                        <p className="text-sm font-medium text-slate-900 mt-1 truncate">
                          {f.title}
                        </p>
                      </div>
                      <span className="text-xs text-slate-500 shrink-0">{f.category}</span>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </div>
        </>
      ) : null}

      {/* Scan History */}
      {history.length > 0 && (
        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-100 flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-900 flex items-center gap-2">
              <Clock className="h-4 w-4 text-slate-400" aria-hidden="true" />
              Saved Local Scans
            </h3>
            <span className="text-xs text-slate-500 tabular-nums">{history.length} saved</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-slate-50 text-xs font-semibold text-slate-500 border-b border-slate-200">
                  <th className="text-left px-6 py-2.5">Target</th>
                  <th className="text-left px-4 py-2.5">Mode</th>
                  <th className="text-right px-4 py-2.5">Findings</th>
                  <th className="text-right px-4 py-2.5">Paths</th>
                  <th className="text-left px-4 py-2.5">Time</th>
                  <th className="text-right px-6 py-2.5">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {history.map((item) => {
                  const isActive = activeReport?.id === item.id;
                  return (
                    <tr
                      key={item.id}
                      className={isActive ? 'bg-blue-50/40' : 'hover:bg-slate-50'}
                    >
                      <td className="px-6 py-3 font-medium text-slate-900">
                        <button
                          type="button"
                          onClick={() => onSelectReport(item.id)}
                          className="text-left hover:text-blue-700"
                        >
                          {item.targetName}
                          {isActive ? (
                            <span className="ml-2 text-xs font-normal text-blue-700">Active</span>
                          ) : null}
                        </button>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600 capitalize">
                        {item.sourceMode.replace('-', ' ')}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800">
                        {item.summary.totalFindings}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800">
                        {item.summary.endpointsFound}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-500 whitespace-nowrap tabular-nums">
                        {new Date(item.scannedAt).toLocaleString()}
                      </td>
                      <td className="px-6 py-3 text-right">
                        <button
                          type="button"
                          onClick={() => onDeleteReport(item.id)}
                          aria-label={`Delete scan ${item.targetName}`}
                          className="p-1.5 text-slate-400 hover:text-red-700 rounded transition-colors"
                        >
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
