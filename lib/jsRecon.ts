// JSRecon-Buddy-grade passive reconnaissance engines:
// 1. Interesting URL/query/code parameter extraction
// 2. JS/Web3 library fingerprinting & offline version advisories
// 3. Offline dependency-confusion hygiene hints (zero external registry pings!)
// 4. Custom passive regex rule runner

import { calculateShannonEntropy, isCommentOnlyLine } from './entropy';
import type {
  AnalyzedAsset,
  CustomRule,
  DependencyHint,
  DetectedLibrary,
  Finding,
  InterestingParam,
} from './types';

function maskSimple(raw: string): string {
  const t = raw.trim();
  if (t.length <= 6) return '••••••';
  if (t.length <= 12) return `${t.slice(0, 2)}${'•'.repeat(t.length - 4)}${t.slice(-2)}`;
  return `${t.slice(0, 4)}${'•'.repeat(Math.min(10, t.length - 8))}${t.slice(-4)}`;
}

const PARAM_CATALOG: Array<{
  pattern: RegExp;
  category: InterestingParam['category'];
  risk: InterestingParam['risk'];
  note: string;
}> = [
  {
    pattern: /^(?:redirect|redirect_?uri|redirect_?url|return_?to|return_?url|next|dest|destination|continue|callback|forward|url|uri|target|fetch_?url|proxy_?url|webhook)$/i,
    category: 'SSRF / Open Redirect',
    risk: 'high',
    note: 'Validate target URLs strictly against relative paths or an explicit origin allowlist.',
  },
  {
    pattern: /^(?:user_?id|account_?id|order_?id|invoice_?id|doc_?id|kyc_?id|tenant_?id|org_?id|owner_?id|profile_?id|id|uuid|role|is_?admin|admin|permission|scope)$/i,
    category: 'IDOR / Access Control',
    risk: 'high',
    note: 'Confirm server-side ownership & RBAC checks enforce least privilege (prevent IDOR / mass assignment).',
  },
  {
    pattern: /^(?:query|q|search|filter|sort|order_?by|where|sql|field|template|tpl|view|file|filename|filepath|path|dir|cmd|exec|eval|include|lang)$/i,
    category: 'Injection / Query',
    risk: 'high',
    note: 'Ensure strict parameterization, allowlists, or path normalization before backend processing.',
  },
  {
    pattern: /^(?:debug|dev|test|preview|beta|feature|flag|verbose|trace|mock|internal|impersonate|bypass|skip_?auth)$/i,
    category: 'Debug / Feature Flag',
    risk: 'medium',
    note: 'Verify debug or override flags cannot be enabled by untrusted clients in production.',
  },
  {
    pattern: /^(?:price|amount|total|subtotal|qty|quantity|discount|coupon|promo|fee|fee_?percent|currency|balance|credit|refund)$/i,
    category: 'Business Logic / Billing',
    risk: 'high',
    note: 'Recalculate prices, fees, and bounds strictly server-side; reject negative/zero amounts.',
  },
  {
    pattern: /^(?:wallet|spender|recipient|to_?address|contract|chain_?id|rpc|rpc_?url|nonce|deadline|signature|permit|allowance|slippage)$/i,
    category: 'Web3 / Signing',
    risk: 'high',
    note: 'Validate chainId, contract allowlists, nonce uniqueness, short deadlines, and exact allowance bounds.',
  },
];

function matchParamMeta(name: string) {
  for (const entry of PARAM_CATALOG) {
    if (entry.pattern.test(name)) return entry;
  }
  return null;
}

function getLineAt(content: string, idx: number): { line: number; text: string } {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < idx && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  const end = content.indexOf('\n', idx);
  return {
    line,
    text: content.slice(lastNl + 1, end === -1 ? content.length : end).trim().slice(0, 140),
  };
}

export function extractInterestingParams(assets: AnalyzedAsset[]): InterestingParam[] {
  const results: InterestingParam[] = [];
  const seen = new Set<string>();

  const record = (
    name: string,
    source: InterestingParam['source'],
    asset: AnalyzedAsset,
    idx: number
  ) => {
    const clean = name.trim();
    if (!clean || clean.length < 2 || clean.length > 40) return;
    const meta = matchParamMeta(clean);
    if (!meta) return;
    const key = `${clean.toLowerCase()}:${asset.name}`;
    if (seen.has(key) || results.length >= 120) return;
    seen.add(key);
    const info = getLineAt(asset.content, idx);
    results.push({
      id: `param-${results.length}-${clean}`,
      name: clean,
      category: meta.category,
      risk: meta.risk,
      source,
      sourceFile: asset.name,
      line: info.line,
      sampleContext: info.text,
      note: meta.note,
    });
  };

  for (const asset of assets) {
    const content = asset.content || '';
    if (!content || asset.kind === 'bytecode') continue;

    // 1. URL query parameters (?foo=bar&baz=qux)
    const queryRe = /[?&]([A-Za-z_][A-Za-z0-9_-]{1,32})=/g;
    let m: RegExpExecArray | null;
    while ((m = queryRe.exec(content)) !== null) {
      record(m[1], 'url-query', asset, m.index);
    }

    // 2. searchParams.get('param') / new URLSearchParams(...).get("param") / req.query.param
    const spRe = /(?:searchParams|URLSearchParams\([^)]*\)|query|params)\s*\.\s*(?:get|has|getAll)\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_-]{1,32})['"]\s*\)/g;
    while ((m = spRe.exec(content)) !== null) {
      record(m[1], 'search-params', asset, m.index);
    }

    const reqQueryRe = /\breq\.(?:query|params|body)\.([A-Za-z_][A-Za-z0-9_]{1,32})\b/g;
    while ((m = reqQueryRe.exec(content)) !== null) {
      record(m[1], 'search-params', asset, m.index);
    }

    // 3. Endpoint template params /orders/:orderId or /orders/{id}
    const tplRe = /\/(?::|\{)([A-Za-z_][A-Za-z0-9_]{1,32})\}?/g;
    while ((m = tplRe.exec(content)) !== null) {
      record(m[1], 'endpoint-template', asset, m.index);
    }

    // 4. Interesting JSON / object keys in JS/JSON
    if (asset.kind === 'javascript' || asset.kind === 'json') {
      const keyRe = /['"]?([A-Za-z_][A-Za-z0-9_]{1,28})['"]?\s*:\s*(?:['"\d{[`tfn]|req\.|location\.)/g;
      let count = 0;
      while ((m = keyRe.exec(content)) !== null && count < 200) {
        count++;
        record(m[1], 'code-key', asset, m.index);
      }
    }
  }

  const rank = { high: 0, medium: 1, low: 2 };
  results.sort((a, b) => rank[a.risk] - rank[b.risk] || a.name.localeCompare(b.name));
  return results;
}

function parseSemver(v: string | null): [number, number, number] | null {
  if (!v) return null;
  const m = /(\d+)\.(\d+)(?:\.(\d+))?/.exec(v);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)];
}

function isOlderThan(version: string | null, target: [number, number, number]): boolean {
  const v = parseSemver(version);
  if (!v) return false;
  if (v[0] !== target[0]) return v[0] < target[0];
  if (v[1] !== target[1]) return v[1] < target[1];
  return v[2] < target[2];
}

interface LibSignature {
  name: string;
  category: DetectedLibrary['category'];
  cdnRe: RegExp;
  bannerRe?: RegExp;
  markerRe?: RegExp;
  pkgName?: string;
  checkAdvisory?: (version: string | null) => { severity: DetectedLibrary['severity']; note: string } | null;
}

const LIB_SIGNATURES: LibSignature[] = [
  {
    name: 'jQuery',
    category: 'utility',
    cdnRe: /jquery[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    bannerRe: /jQuery\s+v?(\d+\.\d+(?:\.\d+)?)/i,
    pkgName: 'jquery',
    checkAdvisory: (v) =>
      isOlderThan(v, [3, 5, 0])
        ? { severity: 'medium', note: 'jQuery < 3.5.0 has known HTML-prefilter XSS issues (CVE-2020-11022/11023).' }
        : null,
  },
  {
    name: 'Lodash',
    category: 'utility',
    cdnRe: /lodash[./@-](\d+\.\d+(?:\.\d+)?)/i,
    bannerRe: /lodash(?:\.js)?\s+v?(\d+\.\d+(?:\.\d+)?)/i,
    pkgName: 'lodash',
    checkAdvisory: (v) =>
      isOlderThan(v, [4, 17, 21])
        ? { severity: 'high', note: 'Lodash < 4.17.21 is vulnerable to prototype pollution & template injection.' }
        : null,
  },
  {
    name: 'Axios',
    category: 'http',
    cdnRe: /axios[./@-](\d+\.\d+(?:\.\d+)?)/i,
    bannerRe: /axios\s+v(\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\baxios\.(?:get|post|put|patch|delete|create)\s*\(/,
    pkgName: 'axios',
    checkAdvisory: (v) =>
      isOlderThan(v, [1, 6, 0])
        ? { severity: 'medium', note: 'Axios < 1.6.0 had XSRF header handling issues (CVE-2023-45857).' }
        : null,
  },
  {
    name: 'React',
    category: 'framework',
    cdnRe: /react[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /__REACT_DEVTOOLS_GLOBAL_HOOK__|react\.element/,
    pkgName: 'react',
  },
  {
    name: 'Next.js',
    category: 'framework',
    cdnRe: /_next\/static\//i,
    markerRe: /__NEXT_DATA__|__BUILD_MANIFEST|createServerReference/,
    pkgName: 'next',
  },
  {
    name: 'Vue.js',
    category: 'framework',
    cdnRe: /vue[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\b__VUE__\b|\bv-html\b/,
    pkgName: 'vue',
  },
  {
    name: 'Angular',
    category: 'framework',
    cdnRe: /angular(?:\.min)?[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\bng-version="(\d+\.\d+\.\d+)"/,
    pkgName: '@angular/core',
  },
  {
    name: 'DOMPurify',
    category: 'sanitizer',
    cdnRe: /dompurify[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /DOMPurify\.sanitize\s*\(/,
    pkgName: 'dompurify',
    checkAdvisory: (v) =>
      isOlderThan(v, [3, 0, 10])
        ? { severity: 'medium', note: 'Review DOMPurify version for mXSS hardening fixes.' }
        : null,
  },
  {
    name: 'Handlebars',
    category: 'template',
    cdnRe: /handlebars[./@-](\d+\.\d+(?:\.\d+)?)/i,
    bannerRe: /handlebars\s+v?(\d+\.\d+(?:\.\d+)?)/i,
    pkgName: 'handlebars',
    checkAdvisory: (v) =>
      isOlderThan(v, [4, 7, 7])
        ? { severity: 'high', note: 'Handlebars < 4.7.7 had prototype pollution / RCE gadgets.' }
        : null,
  },
  {
    name: 'Moment.js',
    category: 'utility',
    cdnRe: /moment[./@-](\d+\.\d+(?:\.\d+)?)/i,
    pkgName: 'moment',
    checkAdvisory: () => ({ severity: 'info', note: 'Moment.js is in maintenance mode; consider date-fns or Temporal.' }),
  },
  {
    name: 'Bootstrap',
    category: 'ui',
    cdnRe: /bootstrap[./@-](\d+\.\d+(?:\.\d+)?)/i,
    pkgName: 'bootstrap',
    checkAdvisory: (v) =>
      isOlderThan(v, [4, 3, 1])
        ? { severity: 'medium', note: 'Bootstrap < 4.3.1 had tooltip/popover XSS issues.' }
        : null,
  },
  {
    name: 'ethers.js',
    category: 'web3',
    cdnRe: /ethers(?:-[a-z]+)?[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\bethers\.(?:providers|BrowserProvider|Contract|MaxUint256)\b/,
    pkgName: 'ethers',
  },
  {
    name: 'web3.js',
    category: 'web3',
    cdnRe: /web3[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\bnew\s+Web3\s*\(/,
    pkgName: 'web3',
  },
  {
    name: 'viem / wagmi',
    category: 'web3',
    cdnRe: /(?:viem|wagmi)[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\b(?:createPublicClient|createWalletClient|useWriteContract|useSignTypedData)\b/,
    pkgName: 'viem',
  },
  {
    name: 'WalletConnect',
    category: 'web3',
    cdnRe: /walletconnect[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\bWalletConnectProvider|@walletconnect\//i,
    pkgName: '@walletconnect/ethereum-provider',
  },
  {
    name: 'CryptoJS',
    category: 'crypto',
    cdnRe: /crypto-js[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\bCryptoJS\.(?:AES|MD5|SHA1)\b/,
    pkgName: 'crypto-js',
  },
  {
    name: 'Marked',
    category: 'template',
    cdnRe: /marked[./@-](\d+\.\d+(?:\.\d+)?)/i,
    markerRe: /\bmarked\.parse\s*\(/,
    pkgName: 'marked',
  },
];

export function fingerprintJsLibraries(assets: AnalyzedAsset[]): DetectedLibrary[] {
  const libs: DetectedLibrary[] = [];
  const seen = new Set<string>();

  const addLib = (
    sig: LibSignature,
    version: string | null,
    sourceFile: string,
    method: DetectedLibrary['detectionMethod']
  ) => {
    const key = sig.name.toLowerCase();
    const existing = libs.find((l) => l.name.toLowerCase() === key);
    if (existing) {
      if (!existing.version && version) {
        existing.version = version;
        existing.detectionMethod = method;
        const adv = sig.checkAdvisory?.(version) ?? null;
        existing.advisory = adv?.note ?? null;
        existing.severity = adv?.severity ?? 'info';
      }
      return;
    }
    if (seen.has(key)) return;
    seen.add(key);
    const adv = sig.checkAdvisory?.(version) ?? null;
    libs.push({
      id: `lib-${libs.length}-${key}`,
      name: sig.name,
      version,
      category: sig.category,
      sourceFile,
      detectionMethod: method,
      advisory: adv?.note ?? null,
      severity: adv?.severity ?? 'info',
    });
  };

  for (const asset of assets) {
    const content = asset.content || '';
    if (!content || asset.kind === 'bytecode') continue;

    // 1. package.json exact versions
    if (asset.kind === 'json' && /package\.json$/i.test(asset.name)) {
      try {
        const pkg = JSON.parse(content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
        for (const sig of LIB_SIGNATURES) {
          if (sig.pkgName && deps[sig.pkgName]) {
            const ver = String(deps[sig.pkgName]).replace(/^[\^~>=<\s]+/, '');
            addLib(sig, ver || null, asset.name, 'package-json');
          }
        }
      } catch {
        // invalid JSON
      }
    }

    // 2. CDN URL / Banner / Code markers
    for (const sig of LIB_SIGNATURES) {
      const cdnMatch = sig.cdnRe.exec(content);
      if (cdnMatch) {
        addLib(sig, cdnMatch[1] ?? null, asset.name, 'cdn-url');
        continue;
      }
      if (sig.bannerRe) {
        const bMatch = sig.bannerRe.exec(content);
        if (bMatch) {
          addLib(sig, bMatch[1] ?? null, asset.name, 'banner');
          continue;
        }
      }
      if (sig.markerRe) {
        const mMatch = sig.markerRe.exec(content);
        if (mMatch) {
          addLib(sig, mMatch[1] ?? null, asset.name, 'bundle-marker');
        }
      }
    }
  }

  const rank = { high: 0, medium: 1, info: 2 };
  libs.sort((a, b) => rank[a.severity] - rank[b.severity] || a.name.localeCompare(b.name));
  return libs;
}

export function detectDependencyConfusionHints(assets: AnalyzedAsset[]): DependencyHint[] {
  const hints: DependencyHint[] = [];
  const seen = new Set<string>();

  const checkPkg = (pkgName: string, sourceFile: string, reason: string) => {
    const clean = pkgName.trim();
    if (!clean || seen.has(clean)) return;
    seen.add(clean);
    hints.push({
      id: `dep-${hints.length}-${clean}`,
      packageName: clean,
      sourceFile,
      reason,
      recommendation:
        'Verify offline that this internal-looking package name is claimed/scoped in your private registry (.npmrc scoping) to prevent dependency confusion.',
    });
  };

  for (const asset of assets) {
    if (asset.kind === 'json' && /package\.json$/i.test(asset.name)) {
      try {
        const pkg = JSON.parse(asset.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
        for (const name of Object.keys(deps)) {
          if (/(?:^|[-_/])(?:internal|private|corp|intranet|enterprise-sdk|proprietary)(?:$|[-_/])/i.test(name)) {
            checkPkg(name, asset.name, 'Internal-looking package identifier listed in package.json (checked strictly offline — no registry ping sent).');
          }
        }
      } catch {
        // Ignore malformed package.json
      }
    }

    if (asset.kind === 'sourcemap') {
      const internalModRe = /node_modules\/((?:@[a-z0-9_-]+\/)?[a-z0-9._-]*(?:internal|private|corp)[a-z0-9._-]*)\//gi;
      let m: RegExpExecArray | null;
      while ((m = internalModRe.exec(asset.content)) !== null && hints.length < 25) {
        checkPkg(m[1], asset.name, 'Internal-looking node_modules path surfaced in source map metadata (offline hygiene check).');
      }
    }
  }

  return hints;
}

export function applyCustomRules(assets: AnalyzedAsset[], customRules: CustomRule[]): Finding[] {
  const findings: Finding[] = [];
  const enabled = customRules.filter((r) => r.enabled && r.pattern.trim().length > 0);
  if (enabled.length === 0) return findings;

  for (const rule of enabled) {
    let regex: RegExp;
    try {
      const safeFlags = (rule.flags || 'gi').replace(/[^gimsuy]/g, '');
      const finalFlags = safeFlags.includes('g') ? safeFlags : `${safeFlags}g`;
      regex = new RegExp(rule.pattern, finalFlags);
    } catch {
      continue; // Skip invalid user regex safely
    }

    for (const asset of assets) {
      if (asset.kind === 'bytecode') continue;
      const content = asset.content || '';
      if (!content || content.length > 500_000) continue;
      regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      let matches = 0;
      const seenLines = new Set<number>();

      while ((m = regex.exec(content)) !== null && matches < 12) {
        if (m[0].length === 0) {
          regex.lastIndex++;
          continue;
        }
        const info = getLineAt(content, m.index);
        if (seenLines.has(info.line)) continue;
        seenLines.add(info.line);
        matches++;

        const captured = m[1] || m[0];
        const entropy = rule.isSecret ? calculateShannonEntropy(captured) : undefined;
        const commented = isCommentOnlyLine(info.text);
        const masked = rule.isSecret ? info.text.replace(captured, maskSimple(captured)) : info.text;

        findings.push({
          id: `custom-${rule.id}-${asset.id}-${info.line}`,
          ruleId: `CUSTOM-${rule.id.slice(0, 8).toUpperCase()}`,
          title: rule.name,
          severity: rule.severity,
          confidence: commented ? 'low' : 'medium',
          confidenceScore: commented ? 30 : 75,
          category: rule.category || 'Custom Rule',
          coverageIds: ['info-disclosure'],
          scope: 'shared',
          file: asset.name,
          line: info.line,
          evidenceMasked: masked,
          hasSecretValue: Boolean(rule.isSecret),
          entropyScore: entropy,
          analysisEngine: 'regex',
          suppressed: commented,
          suppressionReason: commented ? 'Match appears inside a source comment.' : undefined,
          standardRef: 'Custom Organization Rule',
          description: rule.description || 'Matched user-configured passive detection rule.',
          remediation: rule.remediation || 'Review this match against internal security guidelines.',
          status: 'open',
        });
      }
    }
  }

  return findings;
}
