'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Copy,
  Download,
  PencilLine,
  Play,
  Search,
  Sparkles,
  WrapText,
} from 'lucide-react';
import { beautifyAssetContent } from '@/lib/jsBeautifier';
import {
  formatByteSize,
  tokenizeCodeLine,
  type SyntaxTokenType,
} from '@/lib/largeFileScanner';
import type { AnalyzedAsset, Finding } from '@/lib/types';

interface CodeEditorPanelProps {
  asset: AnalyzedAsset;
  findings: Finding[];
  focusLine?: number;
  onSaveAndRerun: (assetId: string, newContent: string) => void;
}

const TOKEN_CLASSES: Record<SyntaxTokenType, string> = {
  plain: 'text-slate-800',
  comment: 'text-slate-400 italic',
  string: 'text-emerald-700',
  keyword: 'text-blue-700 font-semibold',
  number: 'text-amber-700',
  url: 'text-indigo-700 underline decoration-indigo-300',
  tag: 'text-rose-700 font-medium',
};

const WINDOW_LINES = 160;
const MAX_EDITABLE_BYTES = 2_000_000;

export function CodeEditorPanel({
  asset,
  findings,
  focusLine,
  onSaveAndRerun,
}: CodeEditorPanelProps) {
  const [mode, setMode] = useState<'preview' | 'edit'>('preview');
  const [beautified, setBeautified] = useState(false);
  const [wordWrap, setWordWrap] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeLine, setActiveLine] = useState<number>(focusLine || 1);
  const [windowStart, setWindowStart] = useState<number>(1);
  const [draft, setDraft] = useState(asset.content);
  const [copied, setCopied] = useState(false);
  const [savedNote, setSavedNote] = useState(false);

  // Sync when switching files or jumping to a finding line
  useEffect(() => {
    const id = window.setTimeout(() => {
      setDraft(asset.content);
      setMode('preview');
      const target = focusLine && focusLine > 0 ? focusLine : 1;
      setActiveLine(target);
      setWindowStart(Math.max(1, target - 20));
    }, 0);
    return () => window.clearTimeout(id);
  }, [asset.id, asset.content, focusLine]);

  const activeFindings = useMemo(
    () =>
      findings
        .filter((f) => !f.suppressed && f.file === asset.name)
        .sort((a, b) => a.line - b.line),
    [findings, asset.name]
  );

  // Avoid running beautifier on multi-MB minified blobs when raw mode is faster
  const canBeautify = asset.content.length <= 1_500_000;
  const displaySource = useMemo(() => {
    if (beautified && canBeautify) {
      return beautifyAssetContent(asset.content, asset.kind);
    }
    return asset.content;
  }, [asset.content, asset.kind, beautified, canBeautify]);

  const allLines = useMemo(() => displaySource.split('\n'), [displaySource]);
  const totalLines = allLines.length;

  const findingsByLine = useMemo(() => {
    const map = new Map<number, Finding[]>();
    if (beautified && canBeautify) return map;
    for (const f of activeFindings) {
      const bucket = map.get(f.line) ?? [];
      bucket.push(f);
      map.set(f.line, bucket);
    }
    return map;
  }, [activeFindings, beautified, canBeautify]);

  const searchHitLines = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [] as number[];
    const hits: number[] = [];
    for (let i = 0; i < allLines.length; i++) {
      if (allLines[i].toLowerCase().includes(q)) {
        hits.push(i + 1);
        if (hits.length >= 200) break;
      }
    }
    return hits;
  }, [allLines, searchQuery]);

  const searchHitSet = useMemo(() => new Set(searchHitLines), [searchHitLines]);

  const clampedStart = Math.max(1, Math.min(windowStart, Math.max(1, totalLines - WINDOW_LINES + 1)));
  const clampedEnd = Math.min(totalLines, clampedStart + WINDOW_LINES - 1);
  const visibleSlice = allLines.slice(clampedStart - 1, clampedEnd);

  const jumpToLine = (line: number) => {
    const safe = Math.max(1, Math.min(line, totalLines));
    setActiveLine(safe);
    setWindowStart(Math.max(1, safe - 18));
    if (beautified) setBeautified(false);
  };

  const handleStepFinding = (delta: 1 | -1) => {
    if (activeFindings.length === 0) return;
    const currentIdx = activeFindings.findIndex((f) => f.line >= activeLine);
    const base = currentIdx === -1 ? 0 : currentIdx;
    const nextIdx = (base + delta + activeFindings.length) % activeFindings.length;
    jumpToLine(activeFindings[nextIdx].line);
  };

  const handleStepSearch = (delta: 1 | -1) => {
    if (searchHitLines.length === 0) return;
    const idx = searchHitLines.findIndex((ln) => ln >= activeLine);
    const base = idx === -1 ? 0 : idx;
    const nextIdx = (base + delta + searchHitLines.length) % searchHitLines.length;
    const line = searchHitLines[nextIdx];
    setActiveLine(line);
    setWindowStart(Math.max(1, line - 18));
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(mode === 'edit' ? draft : displaySource);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be restricted
    }
  };

  const handleSave = () => {
    const blob = new Blob([mode === 'edit' ? draft : displaySource], {
      type: 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const clean = asset.name.replace(/[^\w.-]+/g, '_');
    a.download = beautified && mode === 'preview' ? `beautified-${clean}` : clean;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleApplyEdit = () => {
    onSaveAndRerun(asset.id, draft);
    setSavedNote(true);
    setTimeout(() => setSavedNote(false), 2000);
  };

  const isDirty = draft !== asset.content;
  const canEdit = asset.sizeBytes <= MAX_EDITABLE_BYTES;

  return (
    <div className="flex flex-col min-w-0 h-full">
      {/* Editor Top Toolbar */}
      <div className="px-4 py-2.5 border-b border-slate-200 bg-white flex flex-col gap-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-mono text-xs font-semibold text-slate-900 truncate max-w-[260px]">
              {asset.name}
            </span>
            <span className="text-[11px] font-mono text-slate-500 whitespace-nowrap tabular-nums">
              {formatByteSize(asset.sizeBytes)} · {totalLines.toLocaleString()} lines
            </span>
            {asset.depth !== undefined ? (
              <span className="text-[11px] font-mono text-blue-700 bg-blue-50 px-1.5 py-0.5 rounded whitespace-nowrap">
                L{asset.depth}
              </span>
            ) : null}
            {asset.truncated ? (
              <span className="text-[11px] font-semibold text-amber-800 bg-amber-50 border border-amber-200 px-1.5 py-0.5 rounded whitespace-nowrap">
                Truncated at cap
              </span>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <div className="inline-flex p-0.5 bg-slate-100 rounded-md" role="group" aria-label="Editor mode">
              <button
                type="button"
                onClick={() => setMode('preview')}
                className={`px-2.5 py-1 text-xs font-semibold rounded transition-colors ${
                  mode === 'preview' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Preview
              </button>
              <button
                type="button"
                onClick={() => setMode('edit')}
                disabled={!canEdit}
                title={canEdit ? 'Edit and re-analyze locally' : 'Inline edit disabled for files over 2 MB'}
                className={`px-2.5 py-1 text-xs font-semibold rounded inline-flex items-center gap-1 transition-colors disabled:opacity-40 ${
                  mode === 'edit' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <PencilLine className="h-3 w-3" aria-hidden="true" />
                Edit
              </button>
            </div>

            {mode === 'preview' ? (
              <>
                <button
                  type="button"
                  onClick={() => setBeautified((v) => !v)}
                  disabled={!canBeautify}
                  title={canBeautify ? 'Toggle beautified view' : 'Beautifier disabled for files over 1.5 MB for speed'}
                  className={`px-2.5 py-1 rounded-md border text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-40 ${
                    beautified
                      ? 'border-blue-200 bg-blue-50 text-blue-800'
                      : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                  {beautified ? 'Beautified' : 'Raw'}
                </button>
                <button
                  type="button"
                  onClick={() => setWordWrap((v) => !v)}
                  className={`px-2 py-1 rounded-md border text-xs font-semibold inline-flex items-center gap-1 whitespace-nowrap ${
                    wordWrap
                      ? 'border-blue-200 bg-blue-50 text-blue-800'
                      : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                  aria-label="Toggle word wrap"
                >
                  <WrapText className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={handleApplyEdit}
                disabled={!isDirty}
                className="px-2.5 py-1 rounded-md bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50 inline-flex items-center gap-1 whitespace-nowrap"
              >
                <Play className="h-3 w-3" aria-hidden="true" />
                {savedNote ? 'Re-analyzed' : 'Save & Re-analyze'}
              </button>
            )}

            <button
              type="button"
              onClick={handleCopy}
              className="px-2.5 py-1 rounded-md border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1 whitespace-nowrap"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-green-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
            <button
              type="button"
              onClick={handleSave}
              className="px-2.5 py-1 rounded-md border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Save
            </button>
          </div>
        </div>

        {/* Search + Bug Jump Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-1 min-w-[200px] max-w-sm">
            <div className="relative flex-1">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Find inside file..."
                className="w-full h-8 pl-8 pr-2 rounded-md border border-slate-300 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 outline-none"
              />
            </div>
            {searchHitLines.length > 0 ? (
              <div className="inline-flex items-center gap-0.5 text-[11px] font-mono text-slate-600 tabular-nums shrink-0">
                <span>{searchHitLines.length}{searchHitLines.length === 200 ? '+' : ''}</span>
                <button
                  type="button"
                  onClick={() => handleStepSearch(-1)}
                  className="p-1 rounded hover:bg-slate-100"
                  aria-label="Previous search match"
                >
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => handleStepSearch(1)}
                  className="p-1 rounded hover:bg-slate-100"
                  aria-label="Next search match"
                >
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ) : null}
          </div>

          {activeFindings.length > 0 ? (
            <div className="flex items-center gap-1.5 shrink-0">
              <span className="text-xs font-semibold text-red-700 tabular-nums">
                {activeFindings.length} bug{activeFindings.length === 1 ? '' : 's'} in file
              </span>
              <button
                type="button"
                onClick={() => handleStepFinding(-1)}
                className="px-2 py-1 rounded border border-slate-300 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
              >
                Prev Bug
              </button>
              <button
                type="button"
                onClick={() => handleStepFinding(1)}
                className="px-2 py-1 rounded border border-slate-300 text-[11px] font-semibold text-slate-700 hover:bg-slate-50"
              >
                Next Bug
              </button>
            </div>
          ) : (
            <span className="text-xs text-slate-400">No active bugs flagged in this file</span>
          )}
        </div>

        {/* Clickable bug context quick-strip */}
        {activeFindings.length > 0 && mode === 'preview' ? (
          <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
            {activeFindings.slice(0, 12).map((f) => {
              const isSelected = activeLine === f.line;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => jumpToLine(f.line)}
                  className={`px-2 py-1 rounded border text-[11px] whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 transition-colors ${
                    isSelected
                      ? 'border-red-300 bg-red-50 text-red-900 font-semibold'
                      : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      f.severity === 'critical'
                        ? 'bg-red-600'
                        : f.severity === 'high'
                          ? 'bg-orange-500'
                          : 'bg-amber-500'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="font-mono">L{f.line}</span>
                  <span className="max-w-[160px] truncate">{f.title}</span>
                </button>
              );
            })}
          </div>
        ) : null}
      </div>

      {/* Editor Body */}
      {mode === 'preview' ? (
        <>
          <div className="overflow-auto max-h-[490px] bg-slate-50 font-mono text-xs leading-relaxed flex-1">
            <table className="w-full border-collapse">
              <tbody>
                {visibleSlice.map((line, i) => {
                  const lineNum = clampedStart + i;
                  const lineFindings = findingsByLine.get(lineNum);
                  const isActive = lineNum === activeLine;
                  const isSearchHit = searchHitSet.has(lineNum);
                  const isMinified = line.length > 600;
                  const displayLine = isMinified ? `${line.slice(0, 580)}… [line truncated visually: ${line.length.toLocaleString()} chars]` : line;
                  const tokens = tokenizeCodeLine(displayLine, asset.kind);

                  return (
                    <tr
                      key={lineNum}
                      onClick={() => setActiveLine(lineNum)}
                      className={
                        lineFindings
                          ? 'bg-red-50/90 hover:bg-red-50'
                          : isSearchHit
                            ? 'bg-amber-100/80'
                            : isActive
                              ? 'bg-blue-50/70'
                              : 'hover:bg-slate-100/60'
                      }
                    >
                      <td className="select-none text-right pr-2.5 pl-2 py-0.5 text-slate-400 tabular-nums align-top w-14 border-r border-slate-200/80 whitespace-nowrap">
                        {lineFindings ? (
                          <span className="inline-block w-1.5 h-1.5 rounded-full bg-red-600 mr-1.5 align-middle" aria-hidden="true" />
                        ) : null}
                        {lineNum}
                      </td>
                      <td className={`pl-3 pr-4 py-0.5 align-top ${wordWrap ? 'whitespace-pre-wrap break-all' : 'whitespace-pre'}`}>
                        {tokens.map((tok, tIdx) => (
                          <span key={tIdx} className={TOKEN_CLASSES[tok.type]}>
                            {tok.value}
                          </span>
                        ))}
                        {lineFindings ? (
                          <div className="mt-1 mb-1 px-2.5 py-1.5 rounded border border-red-200 bg-white font-sans text-[11px] text-slate-700">
                            {lineFindings.map((lf) => (
                              <div key={lf.id} className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold uppercase text-red-700">{lf.severity}</span>
                                <span className="font-semibold text-slate-900">{lf.title}</span>
                                <span className="text-slate-500">· {lf.ruleId}</span>
                              </div>
                            ))}
                          </div>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Window Pagination Bar (keeps 10 MB / 200,000-line files instant) */}
          {totalLines > WINDOW_LINES ? (
            <div className="px-4 py-2 border-t border-slate-200 bg-white flex items-center justify-between gap-2 text-xs text-slate-600">
              <span className="font-mono tabular-nums">
                Showing lines {clampedStart.toLocaleString()}–{clampedEnd.toLocaleString()} of {totalLines.toLocaleString()}
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={clampedStart <= 1}
                  onClick={() => setWindowStart(Math.max(1, clampedStart - WINDOW_LINES))}
                  className="px-2 py-1 rounded border border-slate-300 disabled:opacity-40 hover:bg-slate-50 inline-flex items-center gap-1"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Prev
                </button>
                <button
                  type="button"
                  disabled={clampedEnd >= totalLines}
                  onClick={() => setWindowStart(clampedStart + WINDOW_LINES)}
                  className="px-2 py-1 rounded border border-slate-300 disabled:opacity-40 hover:bg-slate-50 inline-flex items-center gap-1"
                >
                  Next
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          ) : null}
        </>
      ) : (
        <div className="flex-1 flex flex-col bg-white">
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Tab') {
                e.preventDefault();
                const el = e.currentTarget;
                const start = el.selectionStart;
                const end = el.selectionEnd;
                const next = `${draft.slice(0, start)}  ${draft.slice(end)}`;
                setDraft(next);
                requestAnimationFrame(() => {
                  el.selectionStart = el.selectionEnd = start + 2;
                });
              }
            }}
            spellCheck={false}
            aria-label={`Edit ${asset.name}`}
            className="w-full min-h-[480px] p-4 font-mono text-xs leading-relaxed text-slate-900 bg-slate-50 focus:bg-white outline-none resize-y"
          />
          <div className="px-4 py-2 border-t border-slate-200 bg-white flex items-center justify-between text-[11px] text-slate-500">
            <span>{isDirty ? 'Unsaved edits — click "Save & Re-analyze" to rescan locally.' : 'No unsaved changes.'}</span>
            <span className="font-mono tabular-nums">{draft.length.toLocaleString()} chars</span>
          </div>
        </div>
      )}
    </div>
  );
}
