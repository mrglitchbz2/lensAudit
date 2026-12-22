'use client';

import { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode, Loader2, ShieldCheck } from 'lucide-react';
import { buildExtensionZip, getExtensionFiles } from '@/lib/extensionBuilder';

export function ExtensionView() {
  const files = useMemo(() => getExtensionFiles(), []);
  const [selectedPath, setSelectedPath] = useState(files[0]?.path ?? 'manifest.json');
  const [downloading, setDownloading] = useState(false);
  const [copied, setCopied] = useState(false);

  const activeFile = files.find((f) => f.path === selectedPath) ?? files[0];

  const handleDownloadZip = async () => {
    setDownloading(true);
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
      setDownloading(false);
    }
  };

  const handleDownloadSingle = () => {
    if (!activeFile) return;
    const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = activeFile.path;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleCopy = async () => {
    if (!activeFile) return;
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be blocked in sandbox
    }
  };

  return (
    <div className="space-y-6">
      {/* Header card */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="space-y-2 max-w-2xl">
          <h2 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            Chrome Extension v3.0 (Manifest V3)
          </h2>
          <p className="text-sm text-slate-600 leading-relaxed">
            Download the upgraded enterprise MV3 extension combining recursive multi-depth asset crawling (HTML → JS/TS/CSS/XML/JSON → nested JS chunks up to depth 3), 10–12 MB chunked analysis without truncation, IndexedDB full-file storage, categorized endpoints, isolated Shadow DOM overlay, Chrome Side Panel, and a built-in lightweight code editor with surrounding bug context &amp; live re-analyze. Everything runs 100% locally with zero telemetry.
          </p>
          <p className="text-xs text-slate-500 flex items-center gap-1.5 pt-1">
            <ShieldCheck className="h-4 w-4 text-emerald-700 shrink-0" aria-hidden="true" />
            Minimal permissions: activeTab, scripting, storage, downloads, sidePanel · Triggered strictly on click
          </p>
        </div>

        <button
          type="button"
          onClick={handleDownloadZip}
          disabled={downloading}
          className="h-11 px-6 rounded-lg bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800 disabled:opacity-60 transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
        >
          {downloading ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          ) : (
            <Download className="h-4 w-4" aria-hidden="true" />
          )}
          {downloading ? 'Packaging ZIP...' : 'Download Extension ZIP'}
        </button>
      </section>

      {/* Install Steps */}
      <section className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[
          ['01. Extract Archive', 'Unzip lensaudit-extension-mv3.zip into a permanent folder on your computer.'],
          ['02. Open Extensions', 'Navigate to chrome://extensions in Google Chrome, Brave, or Edge.'],
          ['03. Developer Mode', 'Toggle Developer mode on in the top-right corner of the extensions page.'],
          ['04. Load Unpacked', 'Click Load unpacked, select the extracted folder, and pin LensAudit.'],
        ].map(([title, desc]) => (
          <div key={title} className="bg-white border border-slate-200 rounded-xl p-4">
            <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
            <p className="text-xs text-slate-600 mt-1.5 leading-relaxed">{desc}</p>
          </div>
        ))}
      </section>

      {/* Extension Source Browser */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-12">
        <div className="lg:col-span-4 xl:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50/70">
          <div className="px-4 py-3 border-b border-slate-200 text-xs font-semibold text-slate-600">
            Extension Package ({files.length} files + 3 PNG icons)
          </div>
          <nav className="divide-y divide-slate-100" aria-label="Extension source files">
            {files.map((file) => {
              const active = file.path === selectedPath;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => {
                    setSelectedPath(file.path);
                    setCopied(false);
                  }}
                  className={`w-full px-4 py-2.5 text-left transition-colors flex items-start gap-2.5 ${
                    active ? 'bg-white text-blue-700' : 'text-slate-700 hover:bg-white/80'
                  }`}
                >
                  <FileCode className="h-4 w-4 shrink-0 mt-0.5 opacity-70" aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-semibold truncate">{file.path}</div>
                    <div className="text-[11px] text-slate-500 line-clamp-1">{file.description}</div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="lg:col-span-8 xl:col-span-9 flex flex-col min-h-[420px]">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="font-mono text-xs font-semibold text-slate-900 truncate">
                {activeFile.path}
              </div>
              <div className="text-xs text-slate-500 truncate">{activeFile.description}</div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleCopy}
                className="px-2.5 py-1.5 rounded-md border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1 whitespace-nowrap"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-green-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                onClick={handleDownloadSingle}
                className="px-2.5 py-1.5 rounded-md border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Save File
              </button>
            </div>
          </div>
          <pre className="p-4 text-xs font-mono text-slate-800 bg-slate-50 overflow-auto flex-1 max-h-[540px] whitespace-pre leading-relaxed">
            {activeFile.content}
          </pre>
        </div>
      </section>
    </div>
  );
}
