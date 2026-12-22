'use client';

import { useEffect, useState } from 'react';
import { Binary, KeyRound, Loader2, ShieldCheck } from 'lucide-react';
import { analyzeEvmBytecode } from '@/lib/bytecodeAnalyzer';
import type { BytecodeAnalysisResult, EndpointCheckResult } from '@/lib/types';

type ToolTab = 'endpoint' | 'auth-jwt' | 'bytecode';

function decodeJwtPart(segment: string): Record<string, unknown> | null {
  try {
    const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padded = b64.padEnd(b64.length + ((4 - (b64.length % 4)) % 4), '=');
    const parsed = JSON.parse(atob(padded));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

const SAMPLE_BYTECODE =
  '0x608060405263095ea7b3600055633659cfe6600155633ccfd60b6002553215602857600080fd5b60008080806000731111111111111111111111111111111111111111f400';

export function VerificationView() {
  const [tab, setTab] = useState<ToolTab>('endpoint');

  // Safe Read-Only Endpoint Check
  const [epUrl, setEpUrl] = useState('');
  const [epMethod, setEpMethod] = useState<'GET' | 'OPTIONS'>('GET');
  const [epLoading, setEpLoading] = useState(false);
  const [epError, setEpError] = useState<string | null>(null);
  const [epResult, setEpResult] = useState<EndpointCheckResult | null>(null);

  // Local JWT & Cookie Inspector
  const [jwtInput, setJwtInput] = useState('');
  const [cookieInput, setCookieInput] = useState('');
  const [nowMs, setNowMs] = useState<number | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => setNowMs(Date.now()), 0);
    return () => window.clearTimeout(t);
  }, [jwtInput]);

  // Bytecode Lab
  const [bcInput, setBcInput] = useState(SAMPLE_BYTECODE);
  const [bcResult, setBcResult] = useState<BytecodeAnalysisResult | null>(() =>
    analyzeEvmBytecode(SAMPLE_BYTECODE, 'pasted.bin')
  );

  const handleVerifyEndpoint = async (e: React.FormEvent) => {
    e.preventDefault();
    setEpError(null);
    setEpResult(null);
    if (!epUrl.trim()) {
      setEpError('Enter a public http:// or https:// endpoint URL.');
      return;
    }
    setEpLoading(true);
    try {
      const res = await fetch('/api/verify-endpoint', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: epUrl.trim(), method: epMethod }),
      });
      const data = await res.json();
      if (!res.ok || !data?.result) {
        setEpError(data?.error || 'Could not inspect this endpoint.');
        return;
      }
      setEpResult(data.result as EndpointCheckResult);
    } catch {
      setEpError('Network error while checking endpoint configuration.');
    } finally {
      setEpLoading(false);
    }
  };

  // Evaluate JWT locally in memory (never transmitted)
  const jwtParts = jwtInput.trim().split('.');
  const jwtHeader = jwtParts.length >= 2 ? decodeJwtPart(jwtParts[0]) : null;
  const jwtPayload = jwtParts.length >= 2 ? decodeJwtPart(jwtParts[1]) : null;
  const jwtWarnings: string[] = [];
  if (jwtHeader) {
    const alg = String(jwtHeader.alg || '');
    if (alg.toLowerCase() === 'none') jwtWarnings.push('Critical: alg is "none" (unsigned token). Server must always reject unsigned JWTs.');
    else if (/^HS/i.test(alg)) jwtWarnings.push(`Uses symmetric signing (${alg}). Ensure a 256-bit+ server secret and reject RS256-to-HS256 confusion.`);
    if (!jwtPayload?.exp) jwtWarnings.push('No expiration claim (exp) found — access tokens should always be short-lived.');
    else if (nowMs !== null && typeof jwtPayload.exp === 'number' && jwtPayload.exp * 1000 < nowMs) jwtWarnings.push('Token expiration (exp) is in the past.');
    if (!jwtPayload?.iss) jwtWarnings.push('No issuer claim (iss) found.');
    if (!jwtPayload?.aud) jwtWarnings.push('No audience claim (aud) found.');
  }

  // Evaluate Cookie header attributes locally
  const cookieText = cookieInput.trim();
  const cookieChecks = cookieText
    ? [
        { flag: 'HttpOnly', ok: /httponly/i.test(cookieText), note: 'Prevents JavaScript document.cookie theft during XSS.' },
        { flag: 'Secure', ok: /secure/i.test(cookieText), note: 'Restricts cookie transmission strictly to HTTPS.' },
        { flag: 'SameSite', ok: /samesite\s*=\s*(lax|strict|none)/i.test(cookieText), note: 'Defends against cross-site request forgery (CSRF).' },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            Live Check, Auth &amp; Bytecode Lab
          </h2>
          <p className="text-sm text-slate-600 mt-1">
            Run safe read-only header/CORS checks on public endpoints, inspect JWT and cookie configuration locally, or disassemble EVM smart contract bytecode.
          </p>
        </div>

        <div className="grid grid-cols-3 sm:inline-flex items-center p-1 bg-slate-200/60 rounded-lg shrink-0" role="tablist" aria-label="Verification tools">
          {(
            [
              ['endpoint', 'API Check', ShieldCheck],
              ['auth-jwt', 'Auth & JWT', KeyRound],
              ['bytecode', 'Bytecode', Binary],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
                tab === id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Icon className="h-3.5 w-3.5 hidden sm:inline" aria-hidden="true" />
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Safe Read-Only Endpoint Configuration Check */}
      {tab === 'endpoint' && (
        <div className="space-y-5">
          <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
            <p className="text-xs text-slate-600">
              Performs a single unauthenticated read-only <strong className="font-mono">GET</strong> or <strong className="font-mono">OPTIONS</strong> check and inspects response headers only (the body is discarded immediately). Private IPs, localhost, redirects, cookies, and attack payloads are blocked.
            </p>
            <form onSubmit={handleVerifyEndpoint} className="flex flex-col sm:flex-row gap-3">
              <label htmlFor="verify-method" className="sr-only">HTTP method</label>
              <select
                id="verify-method"
                value={epMethod}
                onChange={(e) => setEpMethod(e.target.value as 'GET' | 'OPTIONS')}
                className="h-11 px-3 rounded-lg border border-slate-300 bg-white text-sm font-mono font-semibold text-slate-800 sm:w-32"
              >
                <option value="GET">GET</option>
                <option value="OPTIONS">OPTIONS</option>
              </select>
              <label htmlFor="verify-url" className="sr-only">Public endpoint URL</label>
              <input
                id="verify-url"
                type="text"
                value={epUrl}
                onChange={(e) => setEpUrl(e.target.value)}
                placeholder="https://api.example.com/health"
                className="flex-1 h-11 px-4 rounded-lg border border-slate-300 text-sm text-slate-900 placeholder:text-slate-400"
              />
              <button
                type="submit"
                disabled={epLoading}
                className="h-11 px-5 rounded-lg bg-blue-700 text-white text-sm font-semibold hover:bg-blue-800 disabled:opacity-60 inline-flex items-center justify-center gap-2 whitespace-nowrap"
              >
                {epLoading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
                {epLoading ? 'Checking...' : 'Verify Headers'}
              </button>
            </form>
            {epError && (
              <div role="alert" className="px-4 py-2.5 rounded-lg bg-red-50 border border-red-200 text-sm text-red-800">
                {epError}
              </div>
            )}
          </section>

          {epResult && (
            <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
              <div className="p-5 border-b border-slate-200 grid grid-cols-2 sm:grid-cols-4 gap-4">
                <div>
                  <p className="text-xs text-slate-500">HTTP Status</p>
                  <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums mt-0.5">
                    {epResult.status}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Latency</p>
                  <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums mt-0.5">
                    {epResult.elapsedMs} ms
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">CORS Origin</p>
                  <p className="font-mono text-xs font-semibold text-slate-900 mt-2 truncate">
                    {epResult.corsOrigin || 'Not set'}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Allow Methods</p>
                  <p className="font-mono text-xs font-semibold text-slate-900 mt-2 truncate">
                    {epResult.allowHeader || 'Not advertised'}
                  </p>
                </div>
              </div>

              {epResult.notes.length > 0 && (
                <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 space-y-1">
                  {epResult.notes.map((n, i) => (
                    <p key={i} className="text-xs text-slate-700">{n}</p>
                  ))}
                </div>
              )}

              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="bg-slate-50 border-b border-slate-200 text-xs font-semibold text-slate-500">
                      <th className="text-left px-5 py-2.5">Header</th>
                      <th className="text-left px-4 py-2.5">Status</th>
                      <th className="text-left px-4 py-2.5">Observed</th>
                      <th className="text-left px-5 py-2.5">Recommendation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {epResult.headerAudit.map((h) => (
                      <tr key={h.header}>
                        <td className="px-5 py-2.5 font-mono text-xs text-slate-900 whitespace-nowrap">{h.header}</td>
                        <td className={`px-4 py-2.5 text-xs font-semibold uppercase whitespace-nowrap ${h.status === 'fail' ? 'text-red-700' : h.status === 'warning' ? 'text-amber-700' : h.status === 'pass' ? 'text-green-700' : 'text-slate-600'}`}>
                          {h.status}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-600 break-all max-w-xs">{h.value || 'Missing'}</td>
                        <td className="px-5 py-2.5 text-xs text-slate-600">{h.recommendation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </div>
      )}

      {/* Passive Auth, JWT & Cookie Inspector */}
      {tab === 'auth-jwt' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900">
                Local JWT Structure &amp; Claims Auditor
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Decoded strictly inside your browser memory — tokens are never sent to any server.
              </p>
            </div>
            <div>
              <label htmlFor="jwt-input" className="sr-only">Paste JWT token to inspect locally</label>
              <textarea
                id="jwt-input"
                rows={4}
                value={jwtInput}
                onChange={(e) => setJwtInput(e.target.value)}
                placeholder="Paste a JWT token (header.payload.signature) to review alg, exp, iss, aud..."
                className="w-full p-3 rounded-lg border border-slate-300 font-mono text-xs text-slate-900"
              />
            </div>

            {jwtHeader ? (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <p className="text-xs font-semibold text-slate-700 mb-1">Header</p>
                    <pre className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 font-mono text-xs overflow-auto">
                      {JSON.stringify(jwtHeader, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-slate-700 mb-1">Payload Claims</p>
                    <pre className="p-2.5 rounded-lg bg-slate-50 border border-slate-200 font-mono text-xs overflow-auto">
                      {JSON.stringify(jwtPayload, null, 2)}
                    </pre>
                  </div>
                </div>
                {jwtWarnings.length > 0 ? (
                  <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 space-y-1">
                    {jwtWarnings.map((w, i) => (
                      <p key={i} className="text-xs text-amber-900">{w}</p>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-green-700 font-medium">
                    Header &amp; standard claims present. Always verify signature validation on the server.
                  </p>
                )}
              </div>
            ) : jwtInput.trim() ? (
              <p className="text-xs text-red-700">Input is not a valid base64url-encoded JWT header/payload.</p>
            ) : null}
          </section>

          <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-4">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900">
                Set-Cookie Flag Auditor
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Paste a response <span className="font-mono">Set-Cookie</span> header line to check session protection attributes.
              </p>
            </div>
            <div>
              <label htmlFor="cookie-input" className="sr-only">Paste Set-Cookie header</label>
              <textarea
                id="cookie-input"
                rows={4}
                value={cookieInput}
                onChange={(e) => setCookieInput(e.target.value)}
                placeholder="Set-Cookie: session=abc; Path=/; HttpOnly; Secure; SameSite=Lax"
                className="w-full p-3 rounded-lg border border-slate-300 font-mono text-xs text-slate-900"
              />
            </div>

            {cookieChecks.length > 0 && (
              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
                {cookieChecks.map((c) => (
                  <div key={c.flag} className="px-4 py-3 flex items-start justify-between gap-3">
                    <div>
                      <p className="text-xs font-mono font-semibold text-slate-900">{c.flag}</p>
                      <p className="text-xs text-slate-500 mt-0.5">{c.note}</p>
                    </div>
                    <span className={`text-xs font-semibold shrink-0 ${c.ok ? 'text-green-700' : 'text-red-700'}`}>
                      {c.ok ? 'Present' : 'Missing'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Smart Contract Bytecode Lab */}
      {tab === 'bytecode' && (
        <div className="space-y-5">
          <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-3">
            <h3 className="font-display text-base font-semibold text-slate-900">
              Static EVM Smart Contract Bytecode Disassembler
            </h3>
            <p className="text-xs text-slate-600">
              Skips <span className="font-mono">PUSH1–PUSH32</span> immediate operands and Solidity CBOR metadata trailers to identify privileged opcodes, EIP-1167 / EIP-1967 proxy patterns, and 4-byte ABI selectors locally.
            </p>
            <label htmlFor="bytecode-input" className="sr-only">Paste EVM hex bytecode</label>
            <textarea
              id="bytecode-input"
              rows={4}
              value={bcInput}
              onChange={(e) => setBcInput(e.target.value)}
              placeholder="0x6080604052..."
              className="w-full p-3 rounded-lg border border-slate-300 font-mono text-xs text-slate-900 break-all"
            />
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setBcResult(analyzeEvmBytecode(bcInput, 'pasted.bin'))}
                className="px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800"
              >
                Analyze Bytecode
              </button>
            </div>
          </section>

          {bcResult && (
            <section className="bg-white border border-slate-200 rounded-xl p-5 sm:p-6 space-y-5">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                <div>
                  <p className="text-xs text-slate-500">Byte Length</p>
                  <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums">{bcResult.byteLength}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Proxy Pattern</p>
                  <p className="font-mono text-xs font-semibold text-slate-900 mt-2">{bcResult.proxyPattern}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Solidity Metadata</p>
                  <p className="font-mono text-xs font-semibold text-slate-900 mt-2">{bcResult.hasSolidityMetadata ? 'Detected' : 'Not detected'}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Selectors Found</p>
                  <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums">{bcResult.selectors.length}</p>
                </div>
              </div>

              <div className="space-y-1">
                {bcResult.summaryNotes.map((n, i) => (
                  <p key={i} className="text-xs text-slate-700">{n}</p>
                ))}
              </div>

              {bcResult.opcodes.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-700 mb-2">Watched Opcodes</h4>
                  <div className="overflow-x-auto border border-slate-200 rounded-lg">
                    <table className="w-full text-xs">
                      <thead>
                        <tr className="bg-slate-50 border-b border-slate-200 text-slate-500 font-semibold">
                          <th className="text-left px-4 py-2">Opcode</th>
                          <th className="text-left px-4 py-2">Risk</th>
                          <th className="text-right px-4 py-2">Count</th>
                          <th className="text-left px-4 py-2">Review Note</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {bcResult.opcodes.map((op) => (
                          <tr key={op.opcode}>
                            <td className="px-4 py-2 font-mono font-semibold text-slate-900 whitespace-nowrap">{op.opcode} ({op.hex})</td>
                            <td className={`px-4 py-2 font-semibold uppercase ${op.risk === 'high' ? 'text-orange-700' : op.risk === 'medium' ? 'text-amber-700' : 'text-slate-600'}`}>{op.risk}</td>
                            <td className="px-4 py-2 text-right font-mono tabular-nums">{op.count}</td>
                            <td className="px-4 py-2 text-slate-600">{op.note}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {bcResult.selectors.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-700 mb-2">Recognized Function Selectors (PUSH4)</h4>
                  <div className="overflow-x-auto border border-slate-200 rounded-lg">
                    <table className="w-full text-xs">
                      <thead>
                        <tr className="bg-slate-50 border-b border-slate-200 text-slate-500 font-semibold">
                          <th className="text-left px-4 py-2">Selector</th>
                          <th className="text-left px-4 py-2">Signature</th>
                          <th className="text-left px-4 py-2">Category</th>
                          <th className="text-left px-4 py-2">Note</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {bcResult.selectors.map((s) => (
                          <tr key={s.selector}>
                            <td className="px-4 py-2 font-mono text-slate-900">{s.selector}</td>
                            <td className="px-4 py-2 font-mono text-slate-800">{s.signature}</td>
                            <td className="px-4 py-2 text-slate-600">{s.category}</td>
                            <td className="px-4 py-2 text-slate-600">{s.note}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </section>
          )}
        </div>
      )}
    </div>
  );
}
