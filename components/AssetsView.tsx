'use client';

import { useMemo, useState } from 'react';
import { Check, Copy, Eye, EyeOff, Search, X } from 'lucide-react';
import type { AnalyzedAsset, EndpointCategoryGroup, ScanReport } from '@/lib/types';
import { SeverityLabel } from './SeverityLabel';

type AssetTab =
  | 'endpoints'
  | 'subdomains'
  | 'next-routes'
  | 'requests'
  | 'sourcemaps'
  | 'third-party'
  | 'sensitive'
  | 'bytecode'
  | 'headers'
  | 'files';

interface AssetsViewProps {
  report: ScanReport | null;
  onNavigateOverview: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function AssetsView({ report, onNavigateOverview }: AssetsViewProps) {
  const [tab, setTab] = useState<AssetTab>('endpoints');
  const [search, setSearch] = useState('');
  const [endpointGroup, setEndpointGroup] = useState<'all' | EndpointCategoryGroup>('all');
  const [revealSensitive, setRevealSensitive] = useState(false);
  const [previewAsset, setPreviewAsset] = useState<AnalyzedAsset | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const q = search.trim().toLowerCase();

  const endpoints = useMemo(
    () =>
      (report?.endpoints ?? []).filter((ep) => {
        if (endpointGroup !== 'all' && (ep.categoryGroup || 'third-party-api') !== endpointGroup) {
          return false;
        }
        return !q || `${ep.value} ${ep.kind} ${ep.categoryGroup || ''} ${ep.sourceFile} ${ep.notes}`.toLowerCase().includes(q);
      }),
    [report, q, endpointGroup]
  );

  const subdomains = useMemo(
    () =>
      (report?.subdomains ?? []).filter(
        (s) => !q || `${s.hostname} ${s.environment} ${s.cloudProviderHint || ''} ${s.sourceFile}`.toLowerCase().includes(q)
      ),
    [report, q]
  );

  const thirdParty = useMemo(
    () =>
      (report?.thirdParty ?? []).filter(
        (tp) => !q || `${tp.domain} ${tp.url} ${tp.category} ${tp.resourceType}`.toLowerCase().includes(q)
      ),
    [report, q]
  );

  const sensitive = useMemo(
    () =>
      (report?.sensitiveMatches ?? []).filter(
        (s) => !q || `${s.type} ${s.sourceFile} ${s.notes}`.toLowerCase().includes(q)
      ),
    [report, q]
  );

  const handleCopyCurl = async (id: string, curl: string) => {
    try {
      await navigator.clipboard.writeText(curl);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard may be restricted
    }
  };

  if (!report) {
    return (
      <div className="bg-white border border-slate-200 rounded-xl p-12 text-center">
        <h2 className="font-display text-lg font-semibold text-slate-900">No Asset Inventory Loaded</h2>
        <p className="text-sm text-slate-600 mt-1 max-w-md mx-auto">
          Run a scan first to inspect endpoints, subdomains, Next.js routes, reconstructed requests, source maps, bytecode, and sensitive patterns.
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
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/60 rounded-lg" role="tablist" aria-label="Asset inventory sections">
          {(
            [
              ['endpoints', `Endpoints (${report.endpoints.length})`],
              ['subdomains', `Subdomains (${report.subdomains.length})`],
              ['next-routes', `Next.js (${report.nextRoutes.length})`],
              ['requests', `Requests (${report.reconstructedRequests.length})`],
              ['sourcemaps', `Source Maps (${report.sourceMaps.length})`],
              ['third-party', `3rd-Party (${report.thirdParty.length})`],
              ['sensitive', `Secrets (${report.sensitiveMatches.length})`],
              ['bytecode', `Bytecode (${report.bytecodeResults.length})`],
              ['headers', `Headers (${report.headerAudit.length})`],
              ['files', `Files (${report.assets.length})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`px-2.5 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {(tab === 'endpoints' || tab === 'subdomains' || tab === 'third-party' || tab === 'sensitive') && (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            {tab === 'endpoints' ? (
              <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Filter endpoints by category">
                {(
                  [
                    ['all', 'All'],
                    ['app-endpoint', 'App APIs'],
                    ['auth-admin', 'Auth / Admin'],
                    ['analytics-tracking', 'Analytics'],
                    ['media-embed', 'Media'],
                    ['third-party-api', '3rd-Party'],
                  ] as const
                ).map(([gid, label]) => (
                  <button
                    key={gid}
                    type="button"
                    onClick={() => setEndpointGroup(gid)}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium border transition-colors whitespace-nowrap ${
                      endpointGroup === gid
                        ? 'border-blue-700 bg-blue-50 text-blue-800'
                        : 'border-slate-200 bg-white text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            ) : <div />}
            <div className="flex items-center justify-end gap-2">
              {tab === 'sensitive' && report.sensitiveMatches.length > 0 && (
                <button
                  type="button"
                  onClick={() => setRevealSensitive((v) => !v)}
                  className="h-9 px-3 rounded-lg border border-slate-300 bg-white text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  {revealSensitive ? <EyeOff className="h-3.5 w-3.5" aria-hidden="true" /> : <Eye className="h-3.5 w-3.5" aria-hidden="true" />}
                  {revealSensitive ? 'Mask all' : 'Reveal locally'}
                </button>
              )}
              <div className="relative w-full sm:w-72">
                <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
                <label htmlFor="assets-search" className="sr-only">Filter asset records</label>
                <input
                  id="assets-search"
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter list..."
                  className="w-full h-9 pl-9 pr-3 rounded-lg border border-slate-300 bg-white text-sm text-slate-900"
                />
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        {tab === 'endpoints' && (
          <div className="overflow-x-auto">
            {endpoints.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">No endpoints or paths matched.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Path / URL</th>
                    <th className="text-left px-4 py-2.5 whitespace-nowrap">Type</th>
                    <th className="text-left px-4 py-2.5 whitespace-nowrap">Priority</th>
                    <th className="text-left px-4 py-2.5 whitespace-nowrap">Source</th>
                    <th className="text-left px-5 py-2.5">Review Guidance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {endpoints.map((ep) => (
                    <tr key={ep.id} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-mono text-xs text-slate-900 break-all max-w-sm">{ep.value}</td>
                      <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">{ep.kind}</td>
                      <td className={`px-4 py-3 text-xs font-semibold capitalize whitespace-nowrap ${ep.reviewPriority === 'high' ? 'text-orange-700' : ep.reviewPriority === 'medium' ? 'text-amber-700' : 'text-slate-600'}`}>
                        {ep.reviewPriority}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-500 whitespace-nowrap">{ep.sourceFile}:{ep.line}</td>
                      <td className="px-5 py-3 text-xs text-slate-600 max-w-xs">{ep.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'subdomains' && (
          <div className="overflow-x-auto">
            {subdomains.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">No subdomains extracted from analyzed assets.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Subdomain</th>
                    <th className="text-left px-4 py-2.5">Apex</th>
                    <th className="text-left px-4 py-2.5">Environment</th>
                    <th className="text-left px-4 py-2.5">Cloud / CNAME Hint</th>
                    <th className="text-left px-5 py-2.5">Source</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {subdomains.map((s) => (
                    <tr key={s.id} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-mono text-xs font-medium text-slate-900">{s.hostname}</td>
                      <td className="px-4 py-3 text-xs text-slate-600">{s.apexDomain}</td>
                      <td className={`px-4 py-3 text-xs font-semibold whitespace-nowrap ${s.environment === 'admin-or-internal' || s.environment === 'staging-or-dev' ? 'text-amber-700' : 'text-slate-600'}`}>
                        {s.environment}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600">{s.cloudProviderHint || '—'}</td>
                      <td className="px-5 py-3 font-mono text-xs text-slate-500 whitespace-nowrap">{s.sourceFile}:{s.line}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'next-routes' && (
          <div className="overflow-x-auto">
            {report.nextRoutes.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">No Next.js routes, chunks, or Server Action references detected.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Route</th>
                    <th className="text-left px-4 py-2.5">Router Type</th>
                    <th className="text-left px-4 py-2.5">Source</th>
                    <th className="text-left px-5 py-2.5">Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.nextRoutes.map((r) => (
                    <tr key={r.id} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-mono text-xs font-medium text-slate-900">{r.route}</td>
                      <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">{r.routerType}</td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-500 whitespace-nowrap">{r.sourceFile}</td>
                      <td className="px-5 py-3 text-xs text-slate-600">{r.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'requests' && (
          <div className="divide-y divide-slate-200">
            {report.reconstructedRequests.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">
                No fetch(), axios, XMLHttpRequest, or HAR request entries detected.
              </p>
            ) : (
              report.reconstructedRequests.map((req) => (
                <div key={req.id} className="p-5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs font-mono text-slate-900">
                      <span className="font-bold text-blue-700 mr-2">{req.method}</span>
                      {req.url}
                      <span className="text-slate-500 ml-2">({req.source} · {req.sourceFile}:{req.line})</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopyCurl(req.id, req.curlTemplate)}
                      className="px-2.5 py-1 rounded border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1"
                    >
                      {copiedId === req.id ? <Check className="h-3.5 w-3.5 text-green-700" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
                      {copiedId === req.id ? 'Copied' : 'Copy Redacted cURL'}
                    </button>
                  </div>
                  <pre className="p-3 rounded-lg bg-slate-50 border border-slate-200 font-mono text-xs text-slate-800 overflow-x-auto whitespace-pre-wrap break-all">
                    {req.curlTemplate}
                  </pre>
                  <p className="text-xs text-slate-500">
                    {req.notes}
                    {req.bodyKeys.length > 0 ? ` · Body keys: ${req.bodyKeys.join(', ')}` : ''}
                  </p>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'sourcemaps' && (
          <div className="divide-y divide-slate-200">
            {report.sourceMaps.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">
                No source maps or sourceMappingURL comments found. Upload a .map file or enable same-origin source map retrieval on Live URL scans.
              </p>
            ) : (
              report.sourceMaps.map((sm) => (
                <div key={sm.id} className="p-5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-mono text-xs font-semibold text-slate-900">
                      {sm.file} → {sm.mapRef}
                    </div>
                    <span className={`text-xs font-semibold uppercase ${sm.status === 'parsed' ? 'text-green-700' : sm.status === 'invalid' ? 'text-red-700' : 'text-amber-700'}`}>
                      {sm.status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600">{sm.notes}</p>
                  {sm.sampleSources.length > 0 && (
                    <pre className="p-2.5 rounded bg-slate-50 border border-slate-200 font-mono text-xs text-slate-700 overflow-x-auto">
                      {sm.sampleSources.join('\n')}
                    </pre>
                  )}
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'third-party' && (
          <div className="overflow-x-auto">
            {thirdParty.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">No third-party domains or resources found.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Domain</th>
                    <th className="text-left px-4 py-2.5">Category</th>
                    <th className="text-left px-4 py-2.5">Type</th>
                    <th className="text-left px-4 py-2.5 whitespace-nowrap">SRI Status</th>
                    <th className="text-left px-5 py-2.5">Reference</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {thirdParty.map((tp) => (
                    <tr key={tp.id} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-medium text-slate-900 whitespace-nowrap">{tp.domain}</td>
                      <td className="px-4 py-3 text-xs text-slate-600 capitalize whitespace-nowrap">{tp.category.replace('-', ' ')}</td>
                      <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">{tp.resourceType}</td>
                      <td className={`px-4 py-3 text-xs font-semibold whitespace-nowrap ${tp.hasSri === true ? 'text-green-700' : tp.hasSri === false ? 'text-amber-700' : 'text-slate-500'}`}>
                        {tp.hasSri === null ? 'N/A' : tp.hasSri ? 'Present' : 'Missing'}
                      </td>
                      <td className="px-5 py-3 font-mono text-xs text-slate-500 break-all max-w-sm">{tp.url}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'sensitive' && (
          <div className="overflow-x-auto">
            {sensitive.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">No sensitive key, token, or JWT patterns detected in these assets.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Severity</th>
                    <th className="text-left px-4 py-2.5">Pattern Type</th>
                    <th className="text-right px-4 py-2.5 whitespace-nowrap">Entropy</th>
                    <th className="text-left px-4 py-2.5">Status</th>
                    <th className="text-left px-4 py-2.5">{revealSensitive ? 'Value (Local)' : 'Masked Preview'}</th>
                    <th className="text-left px-5 py-2.5">Location</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {sensitive.map((s) => (
                    <tr key={s.id} className={s.suppressed ? 'bg-slate-50/70 opacity-75' : 'hover:bg-slate-50'}>
                      <td className="px-5 py-3 whitespace-nowrap"><SeverityLabel severity={s.severity} /></td>
                      <td className="px-4 py-3 font-medium text-slate-900">
                        <div>{s.type}</div>
                        {s.suppressionReason ? <div className="text-xs text-slate-500 mt-0.5">{s.suppressionReason}</div> : null}
                        {s.jwtHeader ? <div className="text-xs font-mono text-slate-500 mt-0.5">JWT: {JSON.stringify(s.jwtHeader)}</div> : null}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-700 tabular-nums whitespace-nowrap">
                        {s.entropy !== undefined ? `${s.entropy} b/c` : '—'}
                      </td>
                      <td className={`px-4 py-3 text-xs font-semibold whitespace-nowrap ${s.suppressed ? 'text-slate-500' : 'text-red-700'}`}>
                        {s.suppressed ? 'Suppressed FP' : 'Active'}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-800 break-all max-w-xs">
                        {revealSensitive && s.rawValue ? s.rawValue : s.maskedValue}
                      </td>
                      <td className="px-5 py-3 font-mono text-xs text-slate-500 whitespace-nowrap">{s.sourceFile}:{s.line}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'bytecode' && (
          <div className="divide-y divide-slate-200">
            {report.bytecodeResults.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">
                No EVM bytecode artifacts in this scan. Upload a .bin file or open the Live &amp; Auth Lab → Bytecode tab to disassemble any hex string.
              </p>
            ) : (
              report.bytecodeResults.map((bc) => (
                <div key={bc.id} className="p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-mono text-xs font-semibold text-slate-900">
                      {bc.sourceFile} · {bc.byteLength} bytes · Proxy: {bc.proxyPattern}
                    </div>
                    <span className="text-xs text-slate-500">
                      {bc.hasSolidityMetadata ? 'Solidity CBOR metadata stripped' : 'No CBOR metadata marker'}
                    </span>
                  </div>
                  <div className="space-y-1">
                    {bc.summaryNotes.map((n, i) => (
                      <p key={i} className="text-xs text-slate-700">{n}</p>
                    ))}
                  </div>
                  {bc.selectors.length > 0 && (
                    <div className="text-xs font-mono text-slate-700">
                      Selectors: {bc.selectors.map((s) => `${s.selector} (${s.signature})`).join(' · ')}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'headers' && (
          <div className="overflow-x-auto">
            {report.headerAudit.length === 0 ? (
              <p className="p-10 text-center text-sm text-slate-600">
                HTTP response headers are captured during Live URL scans, HAR uploads, and synthetic samples.
              </p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                    <th className="text-left px-5 py-2.5">Header</th>
                    <th className="text-left px-4 py-2.5">Status</th>
                    <th className="text-left px-4 py-2.5">Observed Value</th>
                    <th className="text-left px-5 py-2.5">Recommendation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.headerAudit.map((h) => (
                    <tr key={h.header} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">{h.header}</td>
                      <td className={`px-4 py-3 text-xs font-semibold uppercase whitespace-nowrap ${h.status === 'fail' ? 'text-red-700' : h.status === 'warning' ? 'text-amber-700' : h.status === 'pass' ? 'text-green-700' : 'text-slate-600'}`}>
                        {h.status}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-600 break-all max-w-xs">{h.value || 'Not present'}</td>
                      <td className="px-5 py-3 text-xs text-slate-600 max-w-sm">{h.recommendation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'files' && (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                  <th className="text-left px-5 py-2.5">File</th>
                  <th className="text-left px-4 py-2.5">Type</th>
                  <th className="text-left px-4 py-2.5">Origin</th>
                  <th className="text-right px-4 py-2.5">Size</th>
                  <th className="text-right px-4 py-2.5">Findings</th>
                  <th className="text-right px-5 py-2.5">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {report.assets.map((asset) => {
                  const count = report.findings.filter((f) => f.file === asset.name && !f.suppressed).length;
                  return (
                    <tr key={asset.id} className="hover:bg-slate-50">
                      <td className="px-5 py-3 font-mono text-xs font-medium text-slate-900">{asset.name}</td>
                      <td className="px-4 py-3 text-xs text-slate-600 uppercase">{asset.kind}</td>
                      <td className="px-4 py-3 text-xs text-slate-500">{asset.origin || 'first-party'}</td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-600 tabular-nums">{formatBytes(asset.sizeBytes)}</td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-800 tabular-nums">{count}</td>
                      <td className="px-5 py-3 text-right">
                        <button type="button" onClick={() => setPreviewAsset(asset)} className="text-xs font-semibold text-blue-700 hover:text-blue-800">
                          Inspect
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {previewAsset && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="asset-modal-title"
          onClick={() => setPreviewAsset(null)}
        >
          <div
            className="w-full max-w-4xl max-h-[85vh] bg-white border border-slate-200 rounded-xl flex flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h3 id="asset-modal-title" className="font-mono text-sm font-semibold text-slate-900">{previewAsset.name}</h3>
                <p className="text-xs text-slate-500">
                  {previewAsset.kind.toUpperCase()} · {formatBytes(previewAsset.sizeBytes)} · Read-only plain-text preview
                </p>
              </div>
              <button type="button" onClick={() => setPreviewAsset(null)} aria-label="Close asset preview" className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100">
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            <pre className="p-5 overflow-auto text-xs font-mono text-slate-800 bg-slate-50 flex-1 whitespace-pre-wrap break-words">
              {previewAsset.content.slice(0, 60000)}
              {previewAsset.content.length > 60000 ? '\n\n... [preview truncated at 60 KB]' : ''}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
