import type { ScanReport } from './types';

export function escapeHtml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function generateJsonReport(report: ScanReport, includeRawSecrets = false): string {
  const sanitized: ScanReport = {
    ...report,
    assets: report.assets.map((a) => ({
      ...a,
      content: `[omitted ${a.sizeBytes} bytes from JSON export]`,
    })),
    findings: report.findings.map((f) => ({
      ...f,
      evidenceRaw: includeRawSecrets ? f.evidenceRaw : undefined,
    })),
    sensitiveMatches: report.sensitiveMatches.map((s) => ({
      ...s,
      rawValue: includeRawSecrets ? s.rawValue : undefined,
    })),
  };
  return JSON.stringify(sanitized, null, 2);
}

export function generateMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];
  const activeFindings = report.findings.filter((f) => !f.suppressed);
  lines.push(`# LensAudit Security Review Report`);
  lines.push('');
  lines.push(`- **Target:** ${report.targetName}`);
  if (report.targetUrl) lines.push(`- **URL:** ${report.targetUrl}`);
  lines.push(`- **Scan Mode:** ${report.sourceMode}`);
  lines.push(`- **Scanned At:** ${new Date(report.scannedAt).toUTCString()}`);
  lines.push('');
  lines.push(`> Note: Generated via passive static/AST, entropy, source-map, bytecode, and header analysis only. No active exploitation payloads, brute-force checks, or unauthorized path probes were executed.`);
  lines.push('');
  lines.push(`## Executive Summary`);
  lines.push('');
  lines.push(`| Metric | Count |`);
  lines.push(`| --- | ---: |`);
  lines.push(`| Active Findings | ${report.summary.totalFindings} |`);
  lines.push(`| Suppressed False Positives | ${report.summary.suppressedCount} |`);
  lines.push(`| Critical | ${report.summary.critical} |`);
  lines.push(`| High | ${report.summary.high} |`);
  lines.push(`| Medium | ${report.summary.medium} |`);
  lines.push(`| Low | ${report.summary.low} |`);
  lines.push(`| Info | ${report.summary.info} |`);
  lines.push(`| AST-Parsed JS Files | ${report.summary.astAnalyzedFiles} |`);
  lines.push(`| Files Analyzed (incl. Source Maps/HAR) | ${report.summary.filesAnalyzed} |`);
  lines.push(`| Endpoints / Paths | ${report.summary.endpointsFound} |`);
  lines.push(`| Subdomains Extracted | ${report.summary.subdomainsFound} |`);
  lines.push(`| Next.js Routes | ${report.summary.nextRoutesFound} |`);
  lines.push(`| Reconstructed Requests | ${report.summary.reconstructedRequests} |`);
  lines.push(`| EVM Bytecode Artifacts | ${report.summary.bytecodeArtifacts} |`);
  lines.push(`| Sensitive Patterns (Masked) | ${report.summary.sensitiveMatches} |`);
  lines.push('');

  if (report.headerAudit.length > 0) {
    lines.push(`## HTTP Response Security Headers`);
    lines.push('');
    lines.push(`| Header | Status | Value | Recommendation |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const h of report.headerAudit) {
      lines.push(`| ${h.header} | ${h.status.toUpperCase()} | ${(h.value || 'Missing').replace(/\|/g, '\\|')} | ${h.recommendation.replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }

  lines.push(`## Active Findings Detail (${activeFindings.length})`);
  lines.push('');
  if (activeFindings.length === 0) {
    lines.push('No active static findings matched.');
    lines.push('');
  } else {
    for (const [idx, f] of activeFindings.entries()) {
      lines.push(`### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`);
      lines.push(
        `- **Rule:** ${f.ruleId} · **Engine:** ${f.analysisEngine || 'regex'} · **Confidence:** ${f.confidenceScore ?? f.confidence} · **Standard:** ${f.standardRef}`
      );
      lines.push(`- **Location:** \`${f.file}\` (Line ${f.line})`);
      if (f.taintFlow) lines.push(`- **Taint Flow:** \`${f.taintFlow}\``);
      if (f.entropyScore !== undefined) lines.push(`- **Shannon Entropy:** ${f.entropyScore} bits/char`);
      lines.push(`- **Evidence (masked):** \`${f.evidenceMasked.replace(/`/g, "'")}\``);
      lines.push(`- **Risk:** ${f.description}`);
      lines.push(`- **Remediation:** ${f.remediation}`);
      lines.push('');
    }
  }

  if (report.subdomains.length > 0) {
    lines.push(`## Extracted Subdomains (${report.subdomains.length})`);
    lines.push('');
    lines.push(`| Subdomain | Environment | Cloud Hint | Source |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const s of report.subdomains) {
      lines.push(`| ${s.hostname} | ${s.environment} | ${s.cloudProviderHint || '—'} | ${s.sourceFile}:${s.line} |`);
    }
    lines.push('');
  }

  if (report.nextRoutes.length > 0) {
    lines.push(`## Next.js Routes (${report.nextRoutes.length})`);
    lines.push('');
    lines.push(`| Route | Router | Source |`);
    lines.push(`| --- | --- | --- |`);
    for (const r of report.nextRoutes) {
      lines.push(`| \`${r.route}\` | ${r.routerType} | ${r.sourceFile} |`);
    }
    lines.push('');
  }

  if (report.reconstructedRequests.length > 0) {
    lines.push(`## Reconstructed HTTP Requests (${report.reconstructedRequests.length})`);
    lines.push('');
    for (const req of report.reconstructedRequests.slice(0, 25)) {
      lines.push(`- **${req.method} \`${req.url}\`** (${req.source}, ${req.sourceFile}:${req.line})`);
    }
    lines.push('');
  }

  if (report.bytecodeResults.length > 0) {
    lines.push(`## Smart Contract Bytecode Analysis (${report.bytecodeResults.length})`);
    lines.push('');
    for (const bc of report.bytecodeResults) {
      lines.push(`### ${bc.sourceFile} (${bc.byteLength} bytes, proxy: ${bc.proxyPattern})`);
      for (const note of bc.summaryNotes) lines.push(`- ${note}`);
      if (bc.selectors.length > 0) {
        lines.push(`- **Selectors:** ${bc.selectors.map((s) => `${s.selector} (${s.signature})`).join(', ')}`);
      }
      lines.push('');
    }
  }

  lines.push(`## Discovered Endpoints & Paths (${report.endpoints.length})`);
  lines.push('');
  if (report.endpoints.length > 0) {
    lines.push(`| Kind | Priority | Path / URL | Source |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const ep of report.endpoints.slice(0, 120)) {
      lines.push(`| ${ep.kind} | ${ep.reviewPriority} | \`${ep.value.replace(/`/g, "'")}\` | ${ep.sourceFile}:${ep.line} |`);
    }
  }
  lines.push('');

  lines.push(`## Sensitive Data Patterns (${report.sensitiveMatches.length}, Masked)`);
  lines.push('');
  if (report.sensitiveMatches.length > 0) {
    lines.push(`| Type | Severity | Entropy | Status | Masked Preview | Source |`);
    lines.push(`| --- | --- | ---: | --- | --- | --- |`);
    for (const s of report.sensitiveMatches) {
      lines.push(
        `| ${s.type} | ${s.severity.toUpperCase()} | ${s.entropy ?? '—'} | ${s.suppressed ? 'Suppressed' : 'Active'} | \`${s.maskedValue}\` | ${s.sourceFile}:${s.line} |`
      );
    }
  }
  lines.push('');

  if ((report.interestingParams ?? []).length > 0) {
    lines.push(`## Interesting Parameters (${report.interestingParams!.length})`);
    lines.push('');
    lines.push(`| Parameter | Category | Risk | Source |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const p of report.interestingParams!.slice(0, 60)) {
      lines.push(`| \`${p.name}\` | ${p.category} | ${p.risk.toUpperCase()} | ${p.sourceFile}:${p.line} |`);
    }
    lines.push('');
  }

  if ((report.libraries ?? []).length > 0) {
    lines.push(`## Detected JS / Web3 Libraries (${report.libraries!.length})`);
    lines.push('');
    lines.push(`| Library | Version | Method | Advisory |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const lib of report.libraries!) {
      lines.push(`| ${lib.name} | ${lib.version || 'inferred'} | ${lib.detectionMethod} | ${(lib.advisory || '—').replace(/\|/g, '\\|')} |`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function generateHtmlReport(report: ScanReport): string {
  const sevColors: Record<string, string> = {
    critical: '#b91c1c',
    high: '#c2410c',
    medium: '#b45309',
    low: '#1d4ed8',
    info: '#475569',
  };

  const activeFindings = report.findings.filter((f) => !f.suppressed);

  const findingRows = activeFindings
    .map(
      (f, idx) => `
      <div class="finding">
        <div class="finding-head">
          <span class="sev" style="color:${sevColors[f.severity] || '#475569'}">${escapeHtml(f.severity.toUpperCase())}</span>
          <strong>${idx + 1}. ${escapeHtml(f.title)}</strong>
        </div>
        <div class="meta">${escapeHtml(f.ruleId)} · Engine: ${escapeHtml(f.analysisEngine || 'regex')} · Confidence: ${escapeHtml(String(f.confidenceScore ?? f.confidence))} · ${escapeHtml(f.file)}:${f.line}</div>
        ${f.taintFlow ? `<div class="meta">Taint Flow: ${escapeHtml(f.taintFlow)}</div>` : ''}
        <pre class="code">${escapeHtml(f.evidenceMasked)}</pre>
        <p><strong>Risk:</strong> ${escapeHtml(f.description)}</p>
        <p><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>
      </div>`
    )
    .join('\n');

  const subdomainRows = report.subdomains
    .map(
      (s) =>
        `<tr><td class="mono">${escapeHtml(s.hostname)}</td><td>${escapeHtml(s.environment)}</td><td>${escapeHtml(s.cloudProviderHint || '—')}</td><td class="mono">${escapeHtml(s.sourceFile)}:${s.line}</td></tr>`
    )
    .join('\n');

  const nextRows = report.nextRoutes
    .map(
      (r) =>
        `<tr><td class="mono">${escapeHtml(r.route)}</td><td>${escapeHtml(r.routerType)}</td><td class="mono">${escapeHtml(r.sourceFile)}</td></tr>`
    )
    .join('\n');

  const bcHtml = report.bytecodeResults
    .map(
      (bc) => `<div class="finding"><strong>${escapeHtml(bc.sourceFile)}</strong> · ${bc.byteLength} bytes · Proxy: ${escapeHtml(bc.proxyPattern)}
        <div class="meta">Opcodes: ${bc.opcodes.map((o) => escapeHtml(`${o.opcode}(${o.count})`)).join(', ') || 'none'}</div>
        <div class="meta">Selectors: ${bc.selectors.map((s) => escapeHtml(`${s.selector} ${s.signature}`)).join(', ') || 'none'}</div>
      </div>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>LensAudit Report — ${escapeHtml(report.targetName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 40px; line-height: 1.5; }
  .wrap { max-width: 980px; margin: 0 auto; }
  h1 { font-size: 26px; margin: 0 0 6px; letter-spacing: -0.02em; }
  h2 { font-size: 18px; margin: 32px 0 12px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0; }
  .sub { color: #475569; font-size: 14px; margin-bottom: 20px; }
  .notice { background: #f8fafc; border: 1px solid #e2e8f0; padding: 12px 16px; border-radius: 6px; font-size: 13px; color: #334155; margin-bottom: 24px; }
  .grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 24px; }
  .stat { border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; }
  .stat .num { font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .stat .lbl { font-size: 11px; color: #64748b; }
  .finding { border: 1px solid #e2e8f0; border-radius: 6px; padding: 14px; margin-bottom: 12px; page-break-inside: avoid; }
  .finding-head { display: flex; gap: 10px; align-items: baseline; margin-bottom: 4px; }
  .sev { font-size: 12px; font-weight: 700; }
  .meta { font-size: 12px; color: #64748b; margin-bottom: 8px; font-family: ui-monospace, SFMono-Regular, monospace; }
  .code { background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px; border-radius: 4px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; margin: 8px 0; white-space: pre-wrap; word-break: break-word; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
  th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { color: #475569; font-weight: 600; background: #f8fafc; }
  .mono { font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; }
  @media print { body { padding: 16px; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>LensAudit Security Review Report</h1>
  <div class="sub">${escapeHtml(report.targetName)}${report.targetUrl ? ` · ${escapeHtml(report.targetUrl)}` : ''} · Scanned ${escapeHtml(new Date(report.scannedAt).toUTCString())}</div>
  <div class="notice">Passive defensive audit combining Acorn AST analysis, Shannon entropy scoring, false-positive suppression, source map recovery, Next.js route extraction, subdomain inventory, EVM bytecode disassembly, and HTTP security header review. Sensitive values are masked by default.</div>

  <div class="grid">
    <div class="stat"><div class="num" style="color:#b91c1c">${report.summary.critical}</div><div class="lbl">Critical</div></div>
    <div class="stat"><div class="num" style="color:#c2410c">${report.summary.high}</div><div class="lbl">High</div></div>
    <div class="stat"><div class="num" style="color:#b45309">${report.summary.medium}</div><div class="lbl">Medium</div></div>
    <div class="stat"><div class="num">${report.summary.suppressedCount}</div><div class="lbl">FP Suppressed</div></div>
    <div class="stat"><div class="num">${report.summary.subdomainsFound}</div><div class="lbl">Subdomains</div></div>
    <div class="stat"><div class="num">${report.summary.reconstructedRequests}</div><div class="lbl">Requests</div></div>
  </div>

  <h2>Active Findings (${activeFindings.length})</h2>
  ${findingRows || '<p>No active static issues matched.</p>'}

  ${report.subdomains.length > 0 ? `<h2>Extracted Subdomains (${report.subdomains.length})</h2><table><thead><tr><th>Subdomain</th><th>Environment</th><th>Cloud Hint</th><th>Source</th></tr></thead><tbody>${subdomainRows}</tbody></table>` : ''}
  ${report.nextRoutes.length > 0 ? `<h2>Next.js Routes (${report.nextRoutes.length})</h2><table><thead><tr><th>Route</th><th>Router</th><th>Source</th></tr></thead><tbody>${nextRows}</tbody></table>` : ''}
  ${report.bytecodeResults.length > 0 ? `<h2>Smart Contract Bytecode Analysis (${report.bytecodeResults.length})</h2>${bcHtml}` : ''}
  ${(report.interestingParams ?? []).length > 0 ? `<h2>Interesting Parameters (${report.interestingParams!.length})</h2><table><thead><tr><th>Parameter</th><th>Category</th><th>Risk</th><th>Source</th></tr></thead><tbody>${report.interestingParams!.slice(0, 60).map((p) => `<tr><td class="mono">${escapeHtml(p.name)}</td><td>${escapeHtml(p.category)}</td><td>${escapeHtml(p.risk.toUpperCase())}</td><td class="mono">${escapeHtml(p.sourceFile)}:${p.line}</td></tr>`).join('')}</tbody></table>` : ''}
  ${(report.libraries ?? []).length > 0 ? `<h2>Detected JS / Web3 Libraries (${report.libraries!.length})</h2><table><thead><tr><th>Library</th><th>Version</th><th>Method</th><th>Advisory</th></tr></thead><tbody>${report.libraries!.map((l) => `<tr><td>${escapeHtml(l.name)}</td><td class="mono">${escapeHtml(l.version || 'inferred')}</td><td>${escapeHtml(l.detectionMethod)}</td><td>${escapeHtml(l.advisory || '—')}</td></tr>`).join('')}</tbody></table>` : ''}
</div>
</body>
</html>`;
}

function csvCell(value: unknown): string {
  const raw = String(value ?? '');
  // Mitigate CSV/Excel formula injection (OWASP CWE-1236)
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function generateCsvReport(report: ScanReport): string {
  const header = [
    'Rule ID',
    'Severity',
    'Status',
    'Engine',
    'Confidence',
    'Category',
    'Title',
    'File',
    'Line',
    'Standard',
    'Evidence (Masked)',
    'Remediation',
  ].map(csvCell).join(',');

  const rows = report.findings
    .filter((f) => !f.suppressed)
    .map((f) =>
      [
        f.ruleId,
        f.severity,
        f.status,
        f.analysisEngine || 'regex',
        f.confidenceScore ?? f.confidence,
        f.category,
        f.title,
        f.file,
        f.line,
        f.standardRef,
        f.evidenceMasked,
        f.remediation,
      ]
        .map(csvCell)
        .join(',')
    );

  return [header, ...rows].join('\n');
}

export function generateSarifReport(report: ScanReport): string {
  const active = report.findings.filter((f) => !f.suppressed);
  const rulesMap = new Map<string, {
    id: string;
    name: string;
    shortDescription: { text: string };
    fullDescription: { text: string };
    help: { text: string };
    defaultConfiguration: { level: 'error' | 'warning' | 'note' };
    properties: { tags: string[] };
  }>();

  const toLevel = (sev: string): 'error' | 'warning' | 'note' =>
    sev === 'critical' || sev === 'high' ? 'error' : sev === 'medium' ? 'warning' : 'note';

  for (const f of active) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.category.replace(/[^A-Za-z0-9]/g, ''),
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        help: { text: `${f.remediation} (${f.standardRef})` },
        defaultConfiguration: { level: toLevel(f.severity) },
        properties: { tags: ['security', f.scope, f.analysisEngine || 'regex'] },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'LensAudit',
            version: '2.0.0',
            informationUri: report.targetUrl || 'https://lensaudit.local',
            rules: Array.from(rulesMap.values()),
          },
        },
        results: active.map((f) => ({
          ruleId: f.ruleId,
          level: toLevel(f.severity),
          message: {
            text: `${f.title}${f.taintFlow ? ` [Taint: ${f.taintFlow}]` : ''} — Masked snippet: ${f.evidenceMasked}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
          properties: {
            severity: f.severity,
            confidenceScore: f.confidenceScore ?? null,
            engine: f.analysisEngine || 'regex',
            entropyScore: f.entropyScore ?? null,
            standardRef: f.standardRef,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
