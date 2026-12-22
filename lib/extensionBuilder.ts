import JSZip from 'jszip';

export interface ExtensionFile {
  path: string;
  description: string;
  language: 'json' | 'javascript' | 'html' | 'css' | 'markdown';
  content: string;
}

const MANIFEST_JSON = JSON.stringify(
  {
    manifest_version: 3,
    name: 'LensAudit — Passive Web2 & Web3 JS Recon Auditor',
    version: '3.0.0',
    description:
      'Passively and recursively inspect HTML, CSS, JS/TS chunks (depth 3, multi-MB chunked analysis), XML, JSON, .env refs, source maps, endpoints, parameters, libraries, and Web2/Web3 risks on the active tab. Includes IndexedDB full-file storage, lightweight code editor with bug context, Shadow DOM overlay, and Side Panel. 100% local, zero telemetry.',
    permissions: ['activeTab', 'scripting', 'storage', 'downloads', 'sidePanel'],
    action: {
      default_popup: 'popup.html',
      default_title: 'LensAudit — JS Recon & Passive Audit',
      default_icon: {
        '16': 'icons/icon16.png',
        '48': 'icons/icon48.png',
        '128': 'icons/icon128.png',
      },
    },
    side_panel: {
      default_path: 'sidepanel.html',
    },
    icons: {
      '16': 'icons/icon16.png',
      '48': 'icons/icon48.png',
      '128': 'icons/icon128.png',
    },
    background: {
      service_worker: 'background.js',
    },
  },
  null,
  2
);

const IDB_JS = `// LensAudit Extension IndexedDB store (supports multi-MB scripts & full bundles without 10 MB chrome.storage limits)
(function () {
  const DB_NAME = 'lensaudit_ext_db';
  const STORE = 'kv';
  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(STORE)) {
          req.result.createObjectStore(STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function idbSet(key, value) {
    const db = await openDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
  }
  async function idbGet(key) {
    const db = await openDb();
    const val = await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readonly');
      const req = tx.objectStore(STORE).get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
    db.close();
    return val;
  }
  self.__LensAuditIDB = { set: idbSet, get: idbGet };
})();
`;

const BACKGROUND_JS = `// LensAudit MV3 Background Service Worker (v3.0)
// Runs strictly on user click. Uses IndexedDB for full multi-MB scripts. Zero telemetry.
importScripts('idb.js');

function updateBadge(tabId, report) {
  if (!report?.summary) return;
  const count = report.summary.total || 0;
  const text = count > 99 ? '99+' : count > 0 ? String(count) : '';
  const hasCritical = (report.summary.critical || 0) > 0;
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: hasCritical ? '#b91c1c' : '#1d4ed8' });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'RUN_PASSIVE_SCAN') {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs[0];
      if (!tab?.id || !tab.url || /^chrome|^edge|^about/.test(tab.url)) {
        sendResponse({ ok: false, error: 'Open a standard http:// or https:// webpage to inspect.' });
        return;
      }
      try {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          files: ['analyzer.js', 'content.js'],
        });
        const response = await chrome.tabs.sendMessage(tab.id, {
          type: 'COLLECT_AND_ANALYZE',
          maxDepth: message.maxDepth || 3,
        });
        if (response?.report) {
          await self.__LensAuditIDB.set('latestReport', response.report);
          await self.__LensAuditIDB.set('latestAssets', response.rawAssets || []);
          try {
            await chrome.storage.local.set({ latestSummary: response.report.summary });
          } catch {}
          updateBadge(tab.id, response.report);
        }
        sendResponse({ ok: true, report: response?.report || null });
      } catch (err) {
        sendResponse({ ok: false, error: String(err?.message || err) });
      }
    });
    return true;
  }

  if (message?.type === 'OPEN_OVERLAY') {
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      const tab = tabs[0];
      if (!tab?.id || !tab.url || /^chrome|^edge|^about/.test(tab.url)) {
        sendResponse({ ok: false, error: 'Overlay can only run on http:// or https:// pages.' });
        return;
      }
      try {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          files: ['overlay.js'],
        });
        sendResponse({ ok: true });
      } catch (err) {
        sendResponse({ ok: false, error: String(err?.message || err) });
      }
    });
    return true;
  }

  if (message?.type === 'GET_LATEST_REPORT') {
    self.__LensAuditIDB.get('latestReport')
      .then((report) => sendResponse({ ok: true, report }))
      .catch(() => sendResponse({ ok: true, report: null }));
    return true;
  }

  if (message?.type === 'GET_LATEST_ASSETS') {
    self.__LensAuditIDB.get('latestAssets')
      .then((assets) => sendResponse({ ok: true, assets: assets || [] }))
      .catch(() => sendResponse({ ok: true, assets: [] }));
    return true;
  }

  if (message?.type === 'SAVE_REPORT_AND_ASSETS') {
    Promise.all([
      self.__LensAuditIDB.set('latestReport', message.report),
      self.__LensAuditIDB.set('latestAssets', message.assets || []),
    ])
      .then(() => sendResponse({ ok: true }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
});
`;

const ANALYZER_JS = `// LensAudit Passive Static Analysis Engine (Self-contained MV3 bundle)
// Zero external calls. Passive analysis only — no exploitation payloads or brute forcing.

(function () {
  function maskSecret(raw) {
    const t = String(raw || '').trim();
    if (t.length <= 6) return '••••••';
    if (t.length <= 12) return t.slice(0, 2) + '••••' + t.slice(-2);
    return t.slice(0, 4) + '••••••••' + t.slice(-4);
  }

  let __lineCache = { ref: '', starts: [0] };
  function getLineIndex(content) {
    if (__lineCache.ref === content) return __lineCache.starts;
    const starts = [0];
    for (let i = 0; i < content.length; i++) {
      if (content.charCodeAt(i) === 10) starts.push(i + 1);
    }
    __lineCache = { ref: content, starts };
    return starts;
  }

  function getLineNumber(content, idx) {
    const starts = getLineIndex(content);
    let lo = 0, hi = starts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if (starts[mid] <= idx) lo = mid + 1;
      else hi = mid - 1;
    }
    const lineIdx = Math.max(0, hi);
    const lineStart = starts[lineIdx];
    const lineEnd = lineIdx + 1 < starts.length ? starts[lineIdx + 1] - 1 : content.length;
    const rawLen = lineEnd - lineStart;
    const lineText = rawLen <= 220
      ? content.slice(lineStart, lineEnd).trim().slice(0, 180)
      : content.slice(Math.max(lineStart, idx - 60), Math.min(lineEnd, idx + 120)).trim().slice(0, 180);
    return { line: lineIdx + 1, lineText };
  }

  function tryDecodeJwtHeader(token) {
    try {
      const part = token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/');
      const padded = part.padEnd(part.length + ((4 - (part.length % 4)) % 4), '=');
      return JSON.parse(atob(padded));
    } catch {
      return null;
    }
  }

  const RULES = [
    {
      ruleId: 'LA-XSS-001',
      title: 'Unsafe innerHTML / outerHTML assignment',
      severity: 'high',
      category: 'DOM XSS Sink',
      standardRef: 'OWASP A03:2021 · CWE-79',
      regex: /\\.\\s*(innerHTML|outerHTML)\\s*=\\s*(?!['"]\\s*['"])/g,
      description: 'Dynamic markup assigned to innerHTML/outerHTML can cause DOM XSS if input is untrusted.',
      remediation: 'Use textContent or sanitize HTML strictly with DOMPurify.',
    },
    {
      ruleId: 'LA-XSS-002',
      title: 'React dangerouslySetInnerHTML / v-html sink',
      severity: 'medium',
      category: 'DOM XSS Sink',
      standardRef: 'OWASP A03:2021 · CWE-79',
      regex: /\\b(dangerouslySetInnerHTML|v-html)\\b/g,
      description: 'Raw HTML rendering bypasses framework auto-escaping.',
      remediation: 'Use safe JSX/template text bindings or DOMPurify.',
    },
    {
      ruleId: 'LA-XSS-003',
      title: 'Legacy document.write / insertAdjacentHTML call',
      severity: 'high',
      category: 'DOM XSS Sink',
      standardRef: 'OWASP A03:2021 · CWE-79',
      regex: /\\b(document\\.write(?:ln)?|insertAdjacentHTML)\\s*\\(/g,
      description: 'Parses raw HTML strings directly into the DOM.',
      remediation: 'Use createElement() and textContent instead.',
    },
    {
      ruleId: 'LA-RCE-001',
      title: 'Dynamic code evaluation via eval() or new Function()',
      severity: 'high',
      category: 'Code Execution Sink',
      standardRef: 'OWASP A03:2021 · CWE-94',
      regex: /(?:^|[^\\w$.])(eval\\s*\\(|new\\s+Function\\s*\\()/gm,
      description: 'Executing dynamic strings increases injection risk and violates strict CSP.',
      remediation: 'Replace with JSON.parse() or explicit parsers.',
    },
    {
      ruleId: 'LA-DOM-001',
      title: 'postMessage sent with wildcard origin ("*")',
      severity: 'medium',
      category: 'postMessage Security',
      standardRef: 'CWE-345',
      regex: /\\.postMessage\\s*\\([^,\\n]+,\\s*['"]\\*['"]\\s*\\)/g,
      description: 'Wildcard targetOrigin broadcasts messages to any embedding origin.',
      remediation: 'Specify the exact expected origin string.',
    },
    {
      ruleId: 'LA-DOM-002',
      title: 'window message listener (verify event.origin check)',
      severity: 'medium',
      category: 'postMessage Security',
      standardRef: 'CWE-345',
      regex: /addEventListener\\s*\\(\\s*['"]message['"]/g,
      description: 'Confirm event.origin is checked strictly against an allowlist.',
      remediation: 'Return early when event.origin does not match expected origins.',
    },
    {
      ruleId: 'LA-DOM-003',
      title: 'Prototype pollution vector (__proto__ / constructor.prototype)',
      severity: 'medium',
      category: 'Prototype Pollution',
      standardRef: 'CWE-1321',
      regex: /__proto__|constructor\\s*\\.\\s*prototype/g,
      description: 'Object merge logic touching prototype properties warrants review.',
      remediation: 'Block __proto__, constructor, and prototype keys or use Map.',
    },
    {
      ruleId: 'LA-AUTH-001',
      title: 'Auth / JWT token stored in localStorage',
      severity: 'medium',
      category: 'Session Storage',
      standardRef: 'OWASP A07:2021 · CWE-522',
      regex: /localStorage\\.setItem\\s*\\(\\s*['"][^'"]*(token|jwt|auth|session|bearer|refresh)[^'"]*['"]/gi,
      description: 'Tokens in localStorage are readable by any script executing on the origin.',
      remediation: 'Prefer HttpOnly, Secure cookies or in-memory short-lived tokens.',
    },
    {
      ruleId: 'LA-INFO-001',
      title: 'Public sourceMappingURL reference',
      severity: 'low',
      category: 'Information Disclosure',
      standardRef: 'OWASP A05:2021 · CWE-200',
      regex: /[#@]\\s*sourceMappingURL\\s*=\\s*([^\\s*]+)/g,
      description: 'Source maps can reveal unminified source code and internal API routes.',
      remediation: 'Keep production source maps private inside error tracking only.',
    },
    {
      ruleId: 'LA-INFO-002',
      title: 'Sensitive dotfile or debug path reference',
      severity: 'medium',
      category: 'Information Disclosure',
      standardRef: 'OWASP A05:2021 · CWE-538',
      regex: /(?:\\/\\.env(?:\\.\\w+)?|\\/\\.git\\/(?:config|HEAD)|\\/debug\\/pprof|\\/actuator\\/env)\\b/gi,
      description: 'Verify these internal configuration/debug paths are blocked publicly.',
      remediation: 'Deny HTTP access to dotfiles and diagnostics at the edge/server.',
    },
    {
      ruleId: 'LA-GQL-001',
      title: 'GraphQL introspection (__schema / __type) reference',
      severity: 'medium',
      category: 'GraphQL Exposure',
      standardRef: 'OWASP API8:2023',
      regex: /\\b(__schema|__type|IntrospectionQuery)\\b/g,
      description: 'Verify production GraphQL introspection is disabled.',
      remediation: 'Disable introspection in production and limit query depth.',
    },
    {
      ruleId: 'LA-SSRF-001',
      title: 'Cloud metadata IP (169.254.169.254) reference',
      severity: 'high',
      category: 'SSRF Exposure Indicator',
      standardRef: 'OWASP A10:2021 · CWE-918',
      regex: /169\\.254\\.169\\.254/g,
      description: 'Confirm backend URL fetchers block link-local and metadata CIDRs.',
      remediation: 'Enforce IMDSv2 and egress IP blocklists.',
    },
    {
      ruleId: 'LA-W3-001',
      title: 'Unlimited token approval (MaxUint256) constant',
      severity: 'high',
      category: 'Web3 Approval Risk',
      standardRef: 'EIP-20 · Allowance Safety',
      regex: /(?:MaxUint256|MAX_UINT256|0x[fF]{64})/g,
      description: 'Infinite ERC-20 approvals increase loss if a spender contract is compromised.',
      remediation: 'Default to exact-amount approvals matching the user transaction.',
    },
    {
      ruleId: 'LA-W3-002',
      title: 'Legacy eth_sign blind-signing RPC call',
      severity: 'critical',
      category: 'Web3 Signing Risk',
      standardRef: 'EIP-712 · Wallet UX',
      regex: /['"]eth_sign['"]/g,
      description: 'eth_sign prompts blind signing of opaque hashes without readable context.',
      remediation: 'Migrate to eth_signTypedData_v4 (EIP-712) structured previews.',
    },
    {
      ruleId: 'LA-W3-003',
      title: 'Permit2 / typed-data signature pattern',
      severity: 'medium',
      category: 'Web3 Permit2 Review',
      standardRef: 'Permit2 · EIP-712',
      regex: /\\b(PermitSingle|PermitBatch|permitTransferFrom|0x000000000022d473030f116ddee9f6b43ac78ba3)\\b/gi,
      description: 'Ensure users clearly see spender, amount, nonce, and short deadline.',
      remediation: 'Bound allowance amounts and use short signature expirations.',
    },
    {
      ruleId: 'LA-W3-004',
      title: 'Insecure unencrypted Web3 RPC URL (http:// or ws://)',
      severity: 'high',
      category: 'Web3 RPC Transport',
      standardRef: 'Web3 Transport Security',
      regex: /\\b(?:http|ws):\\/\\/(?!(?:localhost|127\\.0\\.0\\.1)\\b)[^\\s'"\`,]*(?:rpc|infura|alchemy|quicknode|ankr|mainnet)/gi,
      description: 'Plaintext RPC connections risk response interception or balance spoofing.',
      remediation: 'Switch to HTTPS/WSS exclusively and restrict RPC origins.',
    },
    {
      ruleId: 'LA-SEC-001',
      title: 'Potential hardcoded AWS access key ID',
      severity: 'critical',
      category: 'Sensitive Data Exposure',
      standardRef: 'CWE-798',
      isSecret: true,
      regex: /\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b/g,
      description: 'Cloud access key pattern detected in client-accessible content.',
      remediation: 'Rotate immediately and move credentials to server IAM roles.',
    },
    {
      ruleId: 'LA-SEC-002',
      title: 'Private key PEM header detected',
      severity: 'critical',
      category: 'Sensitive Data Exposure',
      standardRef: 'CWE-321',
      isSecret: true,
      regex: /-----BEGIN\\s+(?:RSA\\s+|EC\\s+|DSA\\s+|OPENSSH\\s+)?PRIVATE\\s+KEY-----/g,
      description: 'Private key material must never be exposed in frontend assets.',
      remediation: 'Revoke, reissue, and store keys only inside a server vault.',
    },
    {
      ruleId: 'LA-SEC-003',
      title: 'Potential hardcoded API secret / token assignment',
      severity: 'high',
      category: 'Sensitive Data Exposure',
      standardRef: 'CWE-798',
      isSecret: true,
      regex: /\\b(?:api[_\\s-]?secret|client[_\\s-]?secret|stripe[_\\s-]?secret|private[_\\s-]?key|auth[_\\s-]?token)\\s*["']?\\s*[:=]\\s*["']([^"'\\s]{10,})["']/gi,
      description: 'Secret-like assignment found in browser asset.',
      remediation: 'Keep secrets server-side and rotate exposed values.',
    },
  ];

  function redactLineSecrets(lineText) {
    return String(lineText || '')
      .replace(/\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b/g, maskSecret)
      .replace(/\\b(eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*)/g, maskSecret)
      .replace(
        /(\\b(?:api[_\\s-]?secret|client[_\\s-]?secret|stripe[_\\s-]?secret|private[_\\s-]?key|auth[_\\s-]?token)\\s*["']?\\s*[:=]\\s*["'])([^"'\\s]{6,})(["'])/gi,
        (_all, pre, val, post) => pre + maskSecret(val) + post
      );
  }

  function shannonEntropy(str) {
    if (!str) return 0;
    const freq = new Map();
    for (let i = 0; i < str.length; i++) freq.set(str[i], (freq.get(str[i]) || 0) + 1);
    let e = 0;
    for (const c of freq.values()) {
      const p = c / str.length;
      e -= p * Math.log2(p);
    }
    return Number(e.toFixed(2));
  }

  function isLikelyPlaceholder(val, lineText) {
    if (/(?:example|sample|dummy|fake|placeholder|changeme|redacted|test[_-]token)/i.test(val)) return 'Placeholder wording';
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(val)) return 'UUID identifier';
    if (/^(.)\\1{6,}$/.test(val)) return 'Low diversity repeating characters';
    const t = String(lineText || '').trim();
    if (t.startsWith('//') || t.startsWith('/*')) return 'Inside comment line';
    return null;
  }

  window.__LensAuditAnalyzer = {
    analyzeBundle: function (targetUrl, assets, extraThirdParty, storageKeyNames) {
      const findings = [];
      const endpoints = [];
      const subdomains = [];
      const nextRoutes = [];
      const sourceMaps = [];
      const requests = [];
      const params = [];
      const libraries = [];
      const sensitive = [];
      const seenFinding = new Set();
      const seenEp = new Set();
      const seenSub = new Set();
      const seenNx = new Set();
      const seenParam = new Set();
      const seenLib = new Set();
      const seenTp = new Set();
      const thirdParty = [];

      const INTERESTING_PARAM_RE = /^(?:redirect|redirect_?uri|return_?to|next|callback|url|uri|target|debug|admin|is_?admin|role|user_?id|order_?id|account_?id|id|file|path|query|q|template|cmd|price|amount|fee|coupon|wallet|spender|nonce|deadline|rpc|chain_?id)$/i;
      const LIB_CHECKS = [
        { name: 'jQuery', re: /jquery[.-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
        { name: 'Lodash', re: /lodash[./@-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
        { name: 'Axios', re: /axios[./@-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
        { name: 'React', re: /react[./@-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
        { name: 'Next.js', re: /_next\\/static\\//i },
        { name: 'ethers.js', re: /ethers(?:-[a-z]+)?[./@-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
        { name: 'web3.js', re: /web3[./@-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
        { name: 'DOMPurify', re: /dompurify[./@-](\\d+\\.\\d+(?:\\.\\d+)?)/i },
      ];

      let targetHost = '';
      try { targetHost = new URL(targetUrl).hostname.toLowerCase(); } catch {}

      for (const tp of extraThirdParty || []) {
        const key = tp.url + ':' + tp.resourceType;
        if (!seenTp.has(key)) {
          seenTp.add(key);
          thirdParty.push(tp);
          if (tp.resourceType === 'script' && tp.hasSri === false) {
            findings.push({
              ruleId: 'LA-SRI-001',
              title: 'External script missing Subresource Integrity (SRI): ' + tp.domain,
              severity: 'medium',
              category: 'Supply Chain / SRI',
              file: targetUrl,
              line: 1,
              evidenceMasked: tp.url,
              standardRef: 'OWASP A08:2021 · CWE-829',
              description: 'Third-party script without an integrity hash can execute altered code if compromised.',
              remediation: 'Add integrity="sha384-..." and crossorigin="anonymous" or self-host.',
            });
          }
        }
      }

      for (const asset of assets || []) {
        const content = asset.content || '';
        for (const rule of RULES) {
          rule.regex.lastIndex = 0;
          let m;
          let count = 0;
          while ((m = rule.regex.exec(content)) !== null && count < 10) {
            const info = getLineNumber(content, m.index);
            const dedup = rule.ruleId + ':' + asset.name + ':' + info.line;
            if (seenFinding.has(dedup)) continue;
            seenFinding.add(dedup);
            count++;
            const capture = m[1] || m[0];
            const entropy = rule.isSecret ? shannonEntropy(capture) : undefined;
            const suppressionReason = isLikelyPlaceholder(capture, info.lineText);
            const masked = redactLineSecrets(
              rule.isSecret ? info.lineText.replace(capture, maskSecret(capture)) : info.lineText
            );
            findings.push({
              ruleId: rule.ruleId,
              title: rule.title,
              severity: rule.severity,
              category: rule.category,
              file: asset.name,
              line: info.line,
              entropy,
              suppressed: Boolean(suppressionReason),
              suppressionReason: suppressionReason || undefined,
              evidenceMasked: masked,
              standardRef: rule.standardRef,
              description: rule.description,
              remediation: rule.remediation,
            });
            if (rule.isSecret && !suppressionReason) {
              sensitive.push({
                type: rule.title,
                severity: rule.severity,
                entropy,
                maskedValue: maskSecret(capture),
                file: asset.name,
                line: info.line,
              });
            }
          }
        }

        // Source map references
        const smRe = /[#@]\\s*sourceMappingURL\\s*=\\s*([^\\s*]+)/g;
        let sm;
        while ((sm = smRe.exec(content)) !== null) {
          sourceMaps.push({ file: asset.name, ref: sm[1].slice(0, 120) });
        }

        // Next.js chunk & manifest routes
        const nxChunkRe = /\\/_next\\/static\\/chunks\\/(app|pages)\\/([A-Za-z0-9_[\\]()./-]+?)(?:-[a-f0-9]{8,})?\\.js/g;
        let nx;
        while ((nx = nxChunkRe.exec(content)) !== null) {
          const r = '/' + nx[2].replace(/\\/?(page|layout|route)$/, '');
          if (!seenNx.has(r)) {
            seenNx.add(r);
            nextRoutes.push({ route: r, type: nx[1] + '-router', file: asset.name });
          }
        }

        // Subdomains
        const subRe = /\\b(?:https?:\\/\\/|wss?:\\/\\/)([a-z0-9-]+(?:\\.[a-z0-9-]+){2,})/gi;
        let sub;
        while ((sub = subRe.exec(content)) !== null && subdomains.length < 60) {
          const host = sub[1].toLowerCase();
          if (/^\\d+\\.\\d+/.test(host) || seenSub.has(host)) continue;
          seenSub.add(host);
          subdomains.push({ hostname: host, file: asset.name });
        }

        // Lightweight fetch() call-site reconstruction
        const fetchRe = /\\bfetch\\s*\\(\\s*['"\`]([^'"\`]+)['"\`](?:\\s*,\\s*\\{[^}]{0,120}method\\s*:\\s*['"]([A-Za-z]+)['"])?/g;
        let fm;
        while ((fm = fetchRe.exec(content)) !== null && requests.length < 30) {
          requests.push({ method: (fm[2] || 'GET').toUpperCase(), url: fm[1], file: asset.name });
        }

        // JWT check
        const jwtRe = /\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*/g;
        let jm;
        while ((jm = jwtRe.exec(content)) !== null) {
          const hdr = tryDecodeJwtHeader(jm[0]);
          if (!hdr) continue;
          const info = getLineNumber(content, jm.index);
          const isNone = String(hdr.alg || '').toLowerCase() === 'none';
          sensitive.push({
            type: isNone ? 'JWT (alg: none)' : 'JWT (alg: ' + hdr.alg + ')',
            severity: isNone ? 'critical' : 'medium',
            entropy: shannonEntropy(jm[0]),
            maskedValue: maskSecret(jm[0]),
            file: asset.name,
            line: info.line,
          });
          findings.push({
            ruleId: 'LA-JWT-001',
            title: isNone ? 'Unsigned JWT (alg: "none")' : 'Embedded JWT token (' + hdr.alg + ')',
            severity: isNone ? 'critical' : 'medium',
            category: 'JWT Security',
            file: asset.name,
            line: info.line,
            evidenceMasked: info.lineText.replace(jm[0], maskSecret(jm[0])),
            standardRef: 'OWASP A07:2021 · CWE-347',
            description: 'JWT tokens should not be hardcoded and alg: none must always be rejected server-side.',
            remediation: 'Pin accepted signing algorithms and keep tokens short-lived in HttpOnly cookies.',
          });
        }

        // Extract endpoints & paths
        const epPatterns = [
          /\\b(wss?:\\/\\/[^\\s'"\`<>),;]+)/gi,
          /['"\`](\\/(?:api|v[1-4]|graphql|admin|internal|auth|oauth|login|otp|2fa|withdraw|kyc|orders|users|wallets|rpc|debug)[A-Za-z0-9_./:\${}-]*)['"\`]/gi,
        ];
        for (const re of epPatterns) {
          let em;
          let count = 0;
          while ((em = re.exec(content)) !== null && count < 40) {
            const val = em[1];
            if (!val || seenEp.has(val)) continue;
            seenEp.add(val);
            count++;
            const info = getLineNumber(content, em.index);
            endpoints.push({ value: val, file: asset.name, line: info.line });
          }
        }
        // Interesting URL/query/searchParams parameters
        const pRe = /[?&]([A-Za-z_][A-Za-z0-9_-]{1,28})=/g;
        let pm;
        while ((pm = pRe.exec(content)) !== null && params.length < 60) {
          const pname = pm[1];
          if (INTERESTING_PARAM_RE.test(pname) && !seenParam.has(pname.toLowerCase())) {
            seenParam.add(pname.toLowerCase());
            params.push({ name: pname, file: asset.name, line: getLineNumber(content, pm.index).line });
          }
        }
        const spRe = /searchParams\\.get\\(\\s*['"]([A-Za-z_][A-Za-z0-9_-]{1,28})['"]\\s*\\)/g;
        while ((pm = spRe.exec(content)) !== null && params.length < 60) {
          const pname = pm[1];
          if (INTERESTING_PARAM_RE.test(pname) && !seenParam.has(pname.toLowerCase())) {
            seenParam.add(pname.toLowerCase());
            params.push({ name: pname, file: asset.name, line: getLineNumber(content, pm.index).line });
          }
        }

        // JS / Web3 Library fingerprinting
        for (const lc of LIB_CHECKS) {
          if (seenLib.has(lc.name)) continue;
          const lm = lc.re.exec(content);
          if (lm) {
            seenLib.add(lc.name);
            libraries.push({ name: lc.name, version: lm[1] || 'detected', file: asset.name });
          }
        }
      }

      const activeFindings = findings.filter((f) => !f.suppressed);
      const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      findings.sort((a, b) => (Boolean(a.suppressed) ? 1 : 0) - (Boolean(b.suppressed) ? 1 : 0) || (rank[a.severity] ?? 5) - (rank[b.severity] ?? 5));

      const uniqueDomains = new Set(thirdParty.map((t) => t.domain).filter((d) => d && d !== targetHost));

      return {
        targetUrl,
        scannedAt: new Date().toISOString(),
        filesAnalyzed: assets.length,
        findings,
        endpoints,
        subdomains,
        nextRoutes,
        sourceMaps,
        requests,
        params,
        libraries,
        thirdParty,
        sensitive,
        storageKeyNames: storageKeyNames || [],
        summary: {
          total: activeFindings.length,
          suppressed: findings.length - activeFindings.length,
          critical: activeFindings.filter((f) => f.severity === 'critical').length,
          high: activeFindings.filter((f) => f.severity === 'high').length,
          medium: activeFindings.filter((f) => f.severity === 'medium').length,
          low: activeFindings.filter((f) => f.severity === 'low').length,
          endpoints: endpoints.length,
          subdomains: subdomains.length,
          nextRoutes: nextRoutes.length,
          sourceMaps: sourceMaps.length,
          params: params.length,
          libraries: libraries.length,
          thirdPartyDomains: uniqueDomains.size,
          sensitive: sensitive.length,
        },
      };
    },
  };
})();
`;

const CONTENT_JS = `// LensAudit v3.0 Recursive Passive Asset Collector (zero truncation up to 10-12 MB/file, 50 MB total, depth 3)
(function () {
  if (window.__LensAuditContentBound) return;
  window.__LensAuditContentBound = true;

  const MAX_HTML_BYTES = 12000000;
  const MAX_ASSET_BYTES = 10000000;
  const MAX_TOTAL_BYTES = 50000000;
  const MAX_ASSETS = 45;
  const CRAWL_EXT_RE = /\\.(js|mjs|cjs|jsx|ts|tsx|css|scss|less|json|xml|svg|yaml|yml|env|map|graphql|gql|toml|sol|txt)(\\?[^"'\\s<>]*)?$/i;

  function detectKind(urlOrName, ct) {
    const l = String(urlOrName || '').toLowerCase();
    const c = String(ct || '').toLowerCase();
    if (/\\.map(\\?|$)/.test(l)) return 'sourcemap';
    if (/\\.html?(\\?|$)/.test(l) || c.includes('text/html')) return 'html';
    if (/\\.(js|mjs|cjs|jsx|ts|tsx)(\\?|$)/.test(l) || c.includes('javascript')) return 'javascript';
    if (/\\.(css|scss|less)(\\?|$)/.test(l) || c.includes('text/css')) return 'css';
    if (/\\.json(\\?|$)/.test(l) || c.includes('application/json')) return 'json';
    if (/\\.(xml|svg)(\\?|$)/.test(l) || c.includes('xml')) return 'xml';
    if (/\\.env|\\.ini|\\.conf|\\.config/.test(l)) return 'env';
    if (/\\.(yaml|yml|toml)(\\?|$)/.test(l)) return 'yaml';
    if (/\\.(sol|vy)(\\?|$)/.test(l)) return 'solidity';
    return 'text';
  }

  function extractRefs(content, baseUrl, origin) {
    const refs = [];
    const seen = new Set();
    const push = (raw) => {
      if (!raw || raw.startsWith('data:') || raw.startsWith('blob:') || raw.includes('\${') || raw.length > 360) return;
      const cleaned = raw.trim().replace(/\\\\u002F/gi, '/').replace(/\\\\\\//g, '/').replace(/[),;'"\`]+$/, '');
      if (!CRAWL_EXT_RE.test(cleaned)) return;
      try {
        const u = new URL(cleaned, baseUrl);
        if (u.origin !== origin) return;
        u.hash = '';
        const norm = u.toString();
        if (!seen.has(norm)) {
          seen.add(norm);
          refs.push(norm);
        }
      } catch {}
    };

    let m;
    const tagRe = /<(?:script|link|iframe|embed|object)\\b[^>]*\\b(?:src|href|data)\\s*=\\s*(?:"([^"]+)"|'([^']+)'|([^\\s>]+))/gi;
    while ((m = tagRe.exec(content)) !== null && refs.length < 120) push(m[1] || m[2] || m[3]);

    const impRe = /(?:\\bimport\\s*\\(\\s*|\\bimport\\s+(?:[\\s\\w*{},]+from\\s+)?|\\brequire\\s*\\(\\s*|\\bimportScripts\\s*\\(\\s*)["'\`]([^"'\`\\n]{1,300})["'\`]/g;
    while ((m = impRe.exec(content)) !== null && refs.length < 120) push(m[1]);

    const pathRe = /["'\`]((?:\\.\\/|\\.\\.\\/|\\/|https?:\\/\\/)[A-Za-z0-9_./:@%-]+\\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|json|xml|yaml|yml|env|graphql|map|sol)(?:\\?[^"'\`\\s<>]{0,100})?)["'\`]/gi;
    while ((m = pathRe.exec(content)) !== null && refs.length < 120) push(m[1]);

    const cssRe = /(?:@import|url\\()\\s*(?:url\\(\\s*)?["']?([^"')]+)["']?/gi;
    while ((m = cssRe.exec(content)) !== null && refs.length < 120) push(m[1]);

    const smRe = /[#@]\\s*sourceMappingURL\\s*=\\s*([^\\s*]+)/g;
    while ((m = smRe.exec(content)) !== null && refs.length < 120) push(m[1]);

    return refs;
  }

  function safeReadStorageKeys(storage) {
    try {
      const keys = [];
      for (let i = 0; i < Math.min(storage.length, 60); i++) {
        const k = storage.key(i);
        if (k) keys.push(k);
      }
      return keys;
    } catch { return []; }
  }

  async function collectAssets(maxDepth) {
    const assets = [];
    const targetUrl = location.href;
    const origin = location.origin;
    const visited = new Set([targetUrl]);
    const queue = [];
    let totalBytes = 0;

    // 1. Full document HTML (up to 12 MB — no more 600 KB truncation!)
    const rawHtml = document.documentElement ? document.documentElement.outerHTML : '';
    const htmlTrunc = rawHtml.length > MAX_HTML_BYTES;
    const html = htmlTrunc ? rawHtml.slice(0, MAX_HTML_BYTES) : rawHtml;
    totalBytes += html.length;
    assets.push({
      name: 'document.html',
      url: targetUrl,
      kind: 'html',
      sizeBytes: html.length,
      depth: 0,
      discoveredFrom: 'active-tab',
      truncated: htmlTrunc,
      content: html,
    });

    const enqueue = (content, baseUrl, parentName, depth) => {
      if (depth > maxDepth) return;
      for (const ref of extractRefs(content, baseUrl, origin)) {
        if (!visited.has(ref)) {
          visited.add(ref);
          queue.push({ url: ref, depth, discoveredFrom: parentName });
        }
      }
    };

    // Seed from Performance API (already loaded SPA chunks) + HTML DOM references
    const perfEntries = performance.getEntriesByType('resource') || [];
    for (const entry of perfEntries) {
      if (entry.name && entry.name.startsWith(origin) && !visited.has(entry.name)) {
        if (CRAWL_EXT_RE.test(entry.name) || entry.initiatorType === 'script' || entry.initiatorType === 'link') {
          visited.add(entry.name);
          queue.push({ url: entry.name, depth: 1, discoveredFrom: 'performance-api' });
        }
      }
    }
    enqueue(html, targetUrl, 'document.html', 1);

    // 2. Recursive BFS crawler across JS -> JS chunks -> TS/CSS/XML/JSON/.env references
    while (queue.length > 0 && assets.length < MAX_ASSETS && totalBytes < MAX_TOTAL_BYTES) {
      const item = queue.shift();
      try {
        const res = await fetch(item.url, { credentials: 'omit' });
        if (!res.ok) continue;
        const rawText = await res.text();
        const cap = Math.min(MAX_ASSET_BYTES, Math.max(0, MAX_TOTAL_BYTES - totalBytes));
        const truncated = rawText.length > cap;
        const text = truncated ? rawText.slice(0, cap) : rawText;
        totalBytes += text.length;

        const kind = detectKind(item.url, res.headers.get('content-type'));
        const name = item.url.replace(origin, '') || item.url;
        assets.push({
          name,
          url: item.url,
          kind,
          sizeBytes: text.length,
          depth: item.depth,
          discoveredFrom: item.discoveredFrom,
          truncated,
          content: text,
        });

        if (item.depth < maxDepth && (kind === 'javascript' || kind === 'html' || kind === 'css' || kind === 'json' || kind === 'xml')) {
          enqueue(text, item.url, name, item.depth + 1);
        }
      } catch {
        // Ignore CORS / unreachable resources
      }
    }

    // 3. Third-party resource & SRI inventory
    const thirdParty = [];
    const nodes = document.querySelectorAll('script[src], link[href], iframe[src]');
    for (const el of nodes) {
      const rawUrl = el.tagName === 'LINK' ? el.getAttribute('href') : el.getAttribute('src');
      if (!rawUrl || !/^https?:\\/\\//i.test(rawUrl)) continue;
      let domain = '';
      try { domain = new URL(rawUrl).hostname.toLowerCase(); } catch { continue; }
      if (domain === location.hostname.toLowerCase()) continue;
      const isScript = el.tagName === 'SCRIPT';
      const isSheet = el.tagName === 'LINK' && (el.getAttribute('rel') || '').toLowerCase().includes('stylesheet');
      const integrity = el.getAttribute('integrity');
      thirdParty.push({
        domain,
        url: rawUrl,
        resourceType: isScript ? 'script' : isSheet ? 'stylesheet' : el.tagName.toLowerCase(),
        hasSri: isScript || isSheet ? Boolean(integrity && /sha(?:256|384|512)-/i.test(integrity)) : null,
      });
    }

    const storageKeys = [
      ...safeReadStorageKeys(localStorage).map((k) => 'localStorage:' + k),
      ...safeReadStorageKeys(sessionStorage).map((k) => 'sessionStorage:' + k),
    ];

    return { targetUrl, assets, thirdParty, storageKeys, totalBytes, discoveredCount: visited.size };
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'COLLECT_AND_ANALYZE') {
      collectAssets(message.maxDepth || 3)
        .then(({ targetUrl, assets, thirdParty, storageKeys, totalBytes, discoveredCount }) => {
          const report = window.__LensAuditAnalyzer.analyzeBundle(targetUrl, assets, thirdParty, storageKeys);
          report.summary.totalBytes = totalBytes;
          report.summary.urlsDiscovered = discoveredCount;
          sendResponse({ ok: true, report, rawAssets: assets });
        })
        .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
      return true;
    }
  });
})();
`;

const POPUP_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>LensAudit</title>
  <link rel="stylesheet" href="popup.css" />
</head>
<body>
  <header>
    <div>
      <h1>LensAudit</h1>
      <p class="sub">Passive Web2 &amp; Web3 Auditor</p>
    </div>
    <button id="scanBtn" class="primary">Scan Tab</button>
  </header>

  <main id="content">
    <p class="empty">Click <strong>Scan Tab</strong> to passively inspect loaded HTML, CSS, JavaScript, third-party scripts (SRI), endpoints, and security patterns locally.</p>
  </main>

  <footer id="actions" class="hidden" style="flex-wrap:wrap;">
    <button id="overlayBtn" class="secondary">Overlay</button>
    <button id="sidePanelBtn" class="secondary">Side Panel</button>
    <button id="viewerBtn" class="secondary">Scripts</button>
    <button id="openReportBtn" class="secondary">Report</button>
    <button id="exportJsonBtn" class="secondary">JSON</button>
  </footer>
  <script src="popup.js"></script>
</body>
</html>
`;

const POPUP_CSS = `body {
  width: 360px;
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: #f8fafc;
  color: #0f172a;
}
header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 14px 16px;
  background: #ffffff;
  border-bottom: 1px solid #e2e8f0;
}
h1 { margin: 0; font-size: 16px; font-weight: 700; }
.sub { margin: 2px 0 0; font-size: 11px; color: #64748b; }
button.primary {
  background: #1d4ed8;
  color: #fff;
  border: none;
  padding: 7px 14px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
button.primary:disabled { opacity: 0.6; cursor: wait; }
button.secondary {
  flex: 1;
  background: #ffffff;
  color: #0f172a;
  border: 1px solid #cbd5e1;
  padding: 7px 10px;
  border-radius: 6px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
main { padding: 14px 16px; max-height: 360px; overflow-y: auto; }
.empty { font-size: 12px; color: #475569; line-height: 1.5; margin: 8px 0; }
.error { font-size: 12px; color: #b91c1c; background: #fef2f2; border: 1px solid #fecaca; padding: 8px 10px; border-radius: 6px; }
.stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 12px; }
.stat { background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px; text-align: center; }
.stat .num { font-size: 16px; font-weight: 700; font-variant-numeric: tabular-nums; }
.stat .lbl { font-size: 10px; color: #64748b; }
.item { background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 8px 10px; margin-bottom: 6px; }
.item-title { font-size: 12px; font-weight: 600; margin-bottom: 2px; }
.item-meta { font-size: 11px; color: #64748b; font-family: ui-monospace, monospace; }
.sev-critical { color: #b91c1c; }
.sev-high { color: #c2410c; }
.sev-medium { color: #b45309; }
.sev-low { color: #1d4ed8; }
footer { display: flex; gap: 8px; padding: 10px 16px; background: #fff; border-top: 1px solid #e2e8f0; }
.hidden { display: none; }
`;

const POPUP_JS = `let currentReport = null;
const scanBtn = document.getElementById('scanBtn');
const contentEl = document.getElementById('content');
const actionsEl = document.getElementById('actions');

function renderText(tag, text, cls) {
  const el = document.createElement(tag);
  el.textContent = text;
  if (cls) el.className = cls;
  return el;
}

function renderReport(report) {
  currentReport = report;
  contentEl.innerHTML = '';
  actionsEl.classList.remove('hidden');

  const stats = document.createElement('div');
  stats.className = 'stats';
  [
    ['Crit', report.summary.critical, 'sev-critical'],
    ['High', report.summary.high, 'sev-high'],
    ['Med', report.summary.medium, 'sev-medium'],
    ['Paths', report.summary.endpoints, ''],
  ].forEach(([lbl, num, cls]) => {
    const box = document.createElement('div');
    box.className = 'stat';
    box.appendChild(renderText('div', String(num), 'num ' + cls));
    box.appendChild(renderText('div', lbl, 'lbl'));
    stats.appendChild(box);
  });
  contentEl.appendChild(stats);

  const activeFindings = (report.findings || []).filter((f) => !f.suppressed);
  const suppressedCount = (report.summary && report.summary.suppressed) || 0;

  if (suppressedCount > 0 || (report.summary && report.summary.subdomains > 0) || (report.summary && report.summary.nextRoutes > 0)) {
    const metaParts = [];
    if (suppressedCount > 0) metaParts.push(suppressedCount + ' FP suppressed');
    if (report.summary.subdomains > 0) metaParts.push(report.summary.subdomains + ' subdomains');
    if (report.summary.nextRoutes > 0) metaParts.push(report.summary.nextRoutes + ' Next.js routes');
    if (report.summary.sourceMaps > 0) metaParts.push(report.summary.sourceMaps + ' source maps');
    contentEl.appendChild(renderText('div', metaParts.join(' · '), 'item-meta'));
  }

  if (!activeFindings.length) {
    contentEl.appendChild(renderText('p', 'No active static findings matched on this page.', 'empty'));
    return;
  }

  activeFindings.slice(0, 8).forEach((f) => {
    const row = document.createElement('div');
    row.className = 'item';
    row.appendChild(renderText('div', f.severity.toUpperCase() + ' · ' + f.title, 'item-title sev-' + f.severity));
    const meta = f.entropy ? f.file + ':' + f.line + ' · H=' + f.entropy : f.file + ':' + f.line;
    row.appendChild(renderText('div', meta, 'item-meta'));
    contentEl.appendChild(row);
  });
}

scanBtn.addEventListener('click', () => {
  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning...';
  chrome.runtime.sendMessage({ type: 'RUN_PASSIVE_SCAN' }, (res) => {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Scan Tab';
    if (!res?.ok) {
      contentEl.innerHTML = '';
      contentEl.appendChild(renderText('div', res?.error || 'Could not scan this tab.', 'error'));
      return;
    }
    renderReport(res.report);
  });
});

document.getElementById('overlayBtn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'OPEN_OVERLAY' }, () => window.close());
});

document.getElementById('sidePanelBtn').addEventListener('click', async () => {
  if (chrome.sidePanel && chrome.tabs) {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.windowId !== undefined) chrome.sidePanel.open({ windowId: tab.windowId });
  }
});

document.getElementById('viewerBtn').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('viewer.html') });
});

document.getElementById('openReportBtn').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('report.html') });
});

document.getElementById('exportJsonBtn').addEventListener('click', () => {
  if (!currentReport) return;
  const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  chrome.downloads.download({ url, filename: 'lensaudit-report.json', saveAs: true });
});

chrome.runtime.sendMessage({ type: 'GET_LATEST_REPORT' }, (res) => {
  if (res?.report) renderReport(res.report);
});
`;

const REPORT_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>LensAudit — Detailed Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }
    .wrap { max-width: 980px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 28px; }
    h1 { margin: 0 0 4px; font-size: 24px; }
    h2 { margin: 28px 0 10px; font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
    .sub { color: #64748b; font-size: 13px; margin-bottom: 18px; }
    .item { border: 1px solid #e2e8f0; border-radius: 6px; padding: 12px 14px; margin-bottom: 10px; }
    .meta { font-size: 12px; color: #64748b; font-family: ui-monospace, monospace; margin: 4px 0; }
    pre { background: #f8fafc; border: 1px solid #e2e8f0; padding: 8px; border-radius: 4px; font-size: 12px; white-space: pre-wrap; word-break: break-word; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #e2e8f0; }
    th { background: #f8fafc; color: #475569; }
    .mono { font-family: ui-monospace, monospace; word-break: break-all; }
    button { background: #1d4ed8; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; font-weight: 600; cursor: pointer; }
    @media print { button { display: none; } body { background: #fff; padding: 0; } .wrap { border: none; } }
  </style>
</head>
<body>
  <div class="wrap">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <div>
        <h1>LensAudit Report</h1>
        <div id="meta" class="sub">Loading...</div>
      </div>
      <button id="printBtn">Print / Save PDF</button>
    </div>
    <div id="body"></div>
  </div>
  <script src="report.js"></script>
</body>
</html>
`;

const REPORT_JS = `document.getElementById('printBtn').addEventListener('click', () => window.print());

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

chrome.storage.local.get(['latestReport'], (data) => {
  const report = data.latestReport;
  const meta = document.getElementById('meta');
  const body = document.getElementById('body');
  if (!report) {
    meta.textContent = 'No scan report found. Run a scan from the extension popup first.';
    return;
  }
  meta.textContent = report.targetUrl + ' · Scanned ' + new Date(report.scannedAt).toLocaleString() + ' · ' + report.filesAnalyzed + ' assets';

  const activeFindings = (report.findings || []).filter((f) => !f.suppressed);
  const suppressedFindings = (report.findings || []).filter((f) => f.suppressed);
  body.appendChild(el('h2', 'Active Findings (' + activeFindings.length + (suppressedFindings.length ? ', ' + suppressedFindings.length + ' FP suppressed' : '') + ')'));
  activeFindings.forEach((f) => {
    const card = el('div', undefined, 'item');
    card.appendChild(el('strong', '[' + f.severity.toUpperCase() + '] ' + f.title));
    const entropyNote = f.entropy ? ' · Entropy ' + f.entropy : '';
    card.appendChild(el('div', f.ruleId + ' · ' + f.standardRef + entropyNote + ' · ' + f.file + ':' + f.line, 'meta'));
    card.appendChild(el('pre', f.evidenceMasked));
    card.appendChild(el('div', 'Remediation: ' + f.remediation));
    body.appendChild(card);
  });

  if (suppressedFindings.length) {
    body.appendChild(el('h2', 'Suppressed False Positives (' + suppressedFindings.length + ')'));
    suppressedFindings.forEach((f) => {
      body.appendChild(el('div', f.ruleId + ' · ' + f.title + ' — ' + (f.suppressionReason || 'Low confidence') + ' (' + f.file + ':' + f.line + ')', 'meta'));
    });
  }

  body.appendChild(el('h2', 'Sensitive Data Patterns (' + report.sensitive.length + ', Masked)'));
  report.sensitive.forEach((s) => {
    const ent = s.entropy ? ' · H=' + s.entropy : '';
    body.appendChild(el('div', s.severity.toUpperCase() + ' · ' + s.type + ' · ' + s.maskedValue + ent + ' (' + s.file + ':' + s.line + ')', 'meta'));
  });

  body.appendChild(el('h2', 'Endpoints & Paths (' + report.endpoints.length + ')'));
  const epTable = document.createElement('table');
  const epHead = document.createElement('tr');
  ['Endpoint / Path', 'Source'].forEach((h) => epHead.appendChild(el('th', h)));
  epTable.appendChild(epHead);
  report.endpoints.forEach((ep) => {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', ep.value, 'mono'));
    tr.appendChild(el('td', ep.file + ':' + ep.line, 'mono'));
    epTable.appendChild(tr);
  });
  body.appendChild(epTable);

  body.appendChild(el('h2', 'Third-Party Resources (' + report.thirdParty.length + ')'));
  const tpTable = document.createElement('table');
  const tpHead = document.createElement('tr');
  ['Domain', 'Type', 'SRI', 'URL'].forEach((h) => tpHead.appendChild(el('th', h)));
  tpTable.appendChild(tpHead);
  report.thirdParty.forEach((tp) => {
    const tr = document.createElement('tr');
    tr.appendChild(el('td', tp.domain));
    tr.appendChild(el('td', tp.resourceType));
    tr.appendChild(el('td', tp.hasSri === null ? 'N/A' : tp.hasSri ? 'Present' : 'Missing'));
    tr.appendChild(el('td', tp.url, 'mono'));
    tpTable.appendChild(tr);
  });
  body.appendChild(tpTable);

  if (report.subdomains && report.subdomains.length) {
    body.appendChild(el('h2', 'Subdomains (' + report.subdomains.length + ')'));
    report.subdomains.forEach((s) => {
      body.appendChild(el('div', s.hostname + ' (' + s.file + ')', 'meta'));
    });
  }

  if (report.nextRoutes && report.nextRoutes.length) {
    body.appendChild(el('h2', 'Next.js Routes (' + report.nextRoutes.length + ')'));
    report.nextRoutes.forEach((r) => {
      body.appendChild(el('div', r.route + ' [' + r.type + '] (' + r.file + ')', 'meta'));
    });
  }

  if (report.sourceMaps && report.sourceMaps.length) {
    body.appendChild(el('h2', 'Source Map References (' + report.sourceMaps.length + ')'));
    report.sourceMaps.forEach((sm) => {
      body.appendChild(el('div', sm.ref + ' (' + sm.file + ')', 'meta'));
    });
  }

  if (report.requests && report.requests.length) {
    body.appendChild(el('h2', 'Observed Fetch Calls (' + report.requests.length + ')'));
    report.requests.forEach((req) => {
      body.appendChild(el('div', req.method + ' ' + req.url + ' (' + req.file + ')', 'meta'));
    });
  }

  if (report.params && report.params.length) {
    body.appendChild(el('h2', 'Interesting Parameters (' + report.params.length + ')'));
    report.params.forEach((p) => {
      body.appendChild(el('div', p.name + ' (' + p.file + ':' + p.line + ')', 'meta'));
    });
  }

  if (report.libraries && report.libraries.length) {
    body.appendChild(el('h2', 'Detected Libraries (' + report.libraries.length + ')'));
    report.libraries.forEach((l) => {
      body.appendChild(el('div', l.name + ' ' + (l.version || '') + ' (' + l.file + ')', 'meta'));
    });
  }
});
`;

const OVERLAY_JS = `// LensAudit Isolated Shadow DOM On-Page Overlay (safe DOM APIs only — zero innerHTML injection)
(function () {
  const HOST_ID = 'lensaudit-shadow-overlay-host';
  const existing = document.getElementById(HOST_ID);
  if (existing) {
    existing.remove();
    return;
  }

  chrome.runtime.sendMessage({ type: 'GET_LATEST_REPORT' }, (res) => {
    const report = res?.report;
    const host = document.createElement('div');
    host.id = HOST_ID;
    host.style.cssText = 'position:fixed;top:16px;right:16px;z-index:2147483647;width:420px;max-width:calc(100vw - 32px);max-height:80vh;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent =
      ':host{all:initial;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}' +
      '.panel{background:#ffffff;border:1px solid #cbd5e1;border-radius:10px;box-shadow:0 18px 40px rgba(15,23,42,.18);display:flex;flex-direction:column;max-height:80vh;overflow:hidden;color:#0f172a;}' +
      '.head{display:flex;justify-content:space-between;align-items:center;padding:10px 14px;background:#f8fafc;border-bottom:1px solid #e2e8f0;}' +
      '.title{font-weight:700;font-size:13px;}' +
      '.close{border:none;background:transparent;font-size:16px;cursor:pointer;color:#475569;padding:2px 6px;}' +
      '.tabs{display:flex;gap:4px;padding:8px 10px;border-bottom:1px solid #e2e8f0;background:#fff;flex-wrap:wrap;}' +
      '.tab{font-size:11px;font-weight:600;border:1px solid #e2e8f0;background:#f8fafc;color:#334155;padding:4px 8px;border-radius:6px;cursor:pointer;}' +
      '.tab.active{background:#1d4ed8;border-color:#1d4ed8;color:#fff;}' +
      '.search{margin:8px 10px 0;padding:6px 9px;border:1px solid #cbd5e1;border-radius:6px;font-size:12px;width:calc(100% - 20px);box-sizing:border-box;}' +
      '.body{padding:10px;overflow-y:auto;font-size:12px;line-height:1.45;}' +
      '.row{border:1px solid #e2e8f0;border-radius:6px;padding:8px;margin-bottom:6px;background:#fff;}' +
      '.meta{font-family:ui-monospace,monospace;font-size:10px;color:#64748b;margin-top:2px;word-break:break-all;}';
    shadow.appendChild(style);

    const panel = document.createElement('div');
    panel.className = 'panel';

    const head = document.createElement('div');
    head.className = 'head';
    const title = document.createElement('span');
    title.className = 'title';
    title.textContent = report
      ? 'LensAudit Overlay · ' + (report.summary.total || 0) + ' findings'
      : 'LensAudit Overlay (No scan yet)';
    const closeBtn = document.createElement('button');
    closeBtn.className = 'close';
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', () => host.remove());
    head.appendChild(title);
    head.appendChild(closeBtn);
    panel.appendChild(head);

    const tabsEl = document.createElement('div');
    tabsEl.className = 'tabs';
    const search = document.createElement('input');
    search.className = 'search';
    search.placeholder = 'Filter visible items...';
    const body = document.createElement('div');
    body.className = 'body';

    panel.appendChild(tabsEl);
    panel.appendChild(search);
    panel.appendChild(body);
    shadow.appendChild(panel);
    document.documentElement.appendChild(host);

    if (!report) {
      const msg = document.createElement('div');
      msg.textContent = 'Run "Scan Tab" from the LensAudit popup first.';
      body.appendChild(msg);
      return;
    }

    let currentTab = 'findings';
    const tabDefs = [
      ['findings', 'Findings'],
      ['endpoints', 'Endpoints'],
      ['params', 'Params'],
      ['libraries', 'Libraries'],
      ['sensitive', 'Secrets'],
    ];

    function renderList() {
      body.textContent = '';
      const q = search.value.trim().toLowerCase();
      let items = [];
      if (currentTab === 'findings') {
        items = (report.findings || [])
          .filter((f) => !f.suppressed)
          .map((f) => ({ head: '[' + f.severity.toUpperCase() + '] ' + f.title, meta: f.file + ':' + f.line + ' · ' + f.evidenceMasked }));
      } else if (currentTab === 'endpoints') {
        items = (report.endpoints || []).map((e) => ({ head: e.value, meta: e.file + ':' + e.line }));
      } else if (currentTab === 'params') {
        items = (report.params || []).map((p) => ({ head: p.name, meta: p.file + ':' + p.line }));
      } else if (currentTab === 'libraries') {
        items = (report.libraries || []).map((l) => ({ head: l.name + ' ' + (l.version || ''), meta: l.file }));
      } else if (currentTab === 'sensitive') {
        items = (report.sensitive || []).map((s) => ({ head: s.type + ' · ' + s.maskedValue, meta: s.file + ':' + s.line }));
      }
      const filtered = q ? items.filter((i) => (i.head + ' ' + i.meta).toLowerCase().includes(q)) : items;
      if (!filtered.length) {
        const empty = document.createElement('div');
        empty.textContent = 'No items matched.';
        body.appendChild(empty);
        return;
      }
      filtered.slice(0, 60).forEach((item) => {
        const row = document.createElement('div');
        row.className = 'row';
        const h = document.createElement('div');
        h.textContent = item.head;
        const m = document.createElement('div');
        m.className = 'meta';
        m.textContent = item.meta;
        row.appendChild(h);
        row.appendChild(m);
        body.appendChild(row);
      });
    }

    function renderTabs() {
      tabsEl.textContent = '';
      tabDefs.forEach(([id, label]) => {
        const btn = document.createElement('button');
        btn.className = 'tab' + (id === currentTab ? ' active' : '');
        btn.textContent = label;
        btn.addEventListener('click', () => {
          currentTab = id;
          renderTabs();
          renderList();
        });
        tabsEl.appendChild(btn);
      });
    }

    search.addEventListener('input', renderList);
    renderTabs();
    renderList();
  });
})();
`;

const SIDEPANEL_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>LensAudit Side Panel</title>
  <link rel="stylesheet" href="popup.css" />
  <style>body{width:auto;min-height:100vh;}main{max-height:none;}</style>
</head>
<body>
  <header>
    <div>
      <h1>LensAudit</h1>
      <p class="sub">JS Recon Side Panel</p>
    </div>
    <button id="scanBtn" class="primary">Scan Tab</button>
  </header>
  <main id="content">
    <p class="empty">Click <strong>Scan Tab</strong> to passively inspect loaded scripts, endpoints, parameters, libraries, and security risks.</p>
  </main>
  <footer>
    <button id="viewerBtn" class="secondary">Scripts</button>
    <button id="reportBtn" class="secondary">Full Report</button>
  </footer>
  <script src="sidepanel.js"></script>
</body>
</html>
`;

const SIDEPANEL_JS = `const contentEl = document.getElementById('content');
const scanBtn = document.getElementById('scanBtn');

function node(tag, text, cls) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = String(text);
  if (cls) el.className = cls;
  return el;
}

function draw(report) {
  contentEl.textContent = '';
  if (!report) {
    contentEl.appendChild(node('p', 'No scan yet. Click Scan Tab to inspect the active page.', 'empty'));
    return;
  }
  const active = (report.findings || []).filter((f) => !f.suppressed);
  contentEl.appendChild(node('div', report.targetUrl, 'item-meta'));
  const stats = node('div', '', 'stats');
  [
    ['Active', active.length, ''],
    ['Paths', (report.endpoints || []).length, ''],
    ['Params', (report.params || []).length, ''],
    ['Libs', (report.libraries || []).length, ''],
  ].forEach(([lbl, num]) => {
    const b = node('div', '', 'stat');
    b.appendChild(node('div', String(num), 'num'));
    b.appendChild(node('div', lbl, 'lbl'));
    stats.appendChild(b);
  });
  contentEl.appendChild(stats);

  active.slice(0, 20).forEach((f) => {
    const row = node('div', '', 'item');
    row.appendChild(node('div', f.severity.toUpperCase() + ' · ' + f.title, 'item-title sev-' + f.severity));
    row.appendChild(node('div', f.file + ':' + f.line, 'item-meta'));
    contentEl.appendChild(row);
  });
}

scanBtn.addEventListener('click', () => {
  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning...';
  chrome.runtime.sendMessage({ type: 'RUN_PASSIVE_SCAN' }, (res) => {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Scan Tab';
    if (res?.report) draw(res.report);
  });
});

document.getElementById('viewerBtn').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('viewer.html') });
});
document.getElementById('reportBtn').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('report.html') });
});

chrome.runtime.sendMessage({ type: 'GET_LATEST_REPORT' }, (res) => draw(res?.report));
`;

const VIEWER_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>LensAudit v3.0 — Code Editor &amp; Bug Context Viewer</title>
  <style>
    body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#f8fafc;color:#0f172a;display:flex;height:100vh;}
    aside{width:300px;background:#fff;border-right:1px solid #e2e8f0;display:flex;flex-direction:column;}
    .aside-head{padding:12px 14px;border-bottom:1px solid #e2e8f0;display:flex;flex-direction:column;gap:8px;}
    .aside-head h2{font-size:13px;margin:0;}
    .aside-list{overflow-y:auto;flex:1;}
    .file{display:block;width:100%;text-align:left;border:none;border-bottom:1px solid #f1f5f9;background:#fff;padding:9px 14px;cursor:pointer;font-family:ui-monospace,monospace;font-size:11px;word-break:break-all;}
    .file.active{background:#eff6ff;color:#1d4ed8;font-weight:600;border-left:3px solid #1d4ed8;}
    .meta{font-family:sans-serif;font-size:10px;color:#64748b;margin-top:2px;}
    main{flex:1;display:flex;flex-direction:column;min-width:0;}
    .bar{padding:10px 14px;background:#fff;border-bottom:1px solid #e2e8f0;display:flex;gap:8px;align-items:center;flex-wrap:wrap;}
    .bugs{padding:6px 14px;background:#fef2f2;border-bottom:1px solid #fecaca;display:flex;gap:6px;overflow-x:auto;font-size:11px;}
    .bug-chip{padding:3px 8px;border:1px solid #fca5a5;border-radius:4px;background:#fff;color:#991b1b;cursor:pointer;white-space:nowrap;font-family:ui-monospace,monospace;}
    input{padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;font-size:12px;}
    button.tool{padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;font-size:12px;font-weight:600;cursor:pointer;}
    button.tool.primary{background:#1d4ed8;color:#fff;border-color:#1d4ed8;}
    .code-wrap{flex:1;overflow:auto;font-family:ui-monospace,monospace;font-size:12px;line-height:1.5;background:#f8fafc;}
    .line{display:flex;white-space:pre;}
    .line.bug{background:#fee2e2;color:#7f1d1d;font-weight:600;}
    .ln{width:54px;text-align:right;padding:0 10px;color:#94a3b8;user-select:none;border-right:1px solid #e2e8f0;flex-shrink:0;}
    .txt{padding:0 12px;}
    textarea#editor{flex:1;width:100%;border:none;padding:14px;font-family:ui-monospace,monospace;font-size:12px;box-sizing:border-box;outline:none;background:#fff;}
    .pager{padding:8px 14px;background:#fff;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#475569;}
    .hidden{display:none;}
  </style>
</head>
<body>
  <aside>
    <div class="aside-head">
      <h2>Captured Assets (IndexedDB)</h2>
      <input id="fileFilter" placeholder="Filter .js, .ts, .xml, .env..." />
    </div>
    <div id="fileList" class="aside-list"></div>
  </aside>
  <main>
    <div class="bar">
      <input id="filterInput" placeholder="Search line inside file..." style="flex:1;max-width:260px;" />
      <button id="toggleMode" class="tool">Edit Mode</button>
      <button id="rerunBtn" class="tool primary hidden">Save &amp; Re-analyze</button>
      <button id="toggleBeautify" class="tool">Beautify: OFF</button>
      <button id="prevBug" class="tool">Prev Bug</button>
      <button id="nextBug" class="tool">Next Bug</button>
      <button id="saveFile" class="tool">Download</button>
    </div>
    <div id="bugBar" class="bugs hidden"></div>
    <div id="codeView" class="code-wrap">Loading captured scripts from IndexedDB...</div>
    <textarea id="editor" class="hidden" spellcheck="false"></textarea>
    <div id="pager" class="pager"></div>
  </main>
  <script src="analyzer.js"></script>
  <script src="viewer.js"></script>
</body>
</html>
`;

const VIEWER_JS = `function simpleBeautify(src) {
  let out = '';
  let indent = 0;
  let inStr = null;
  let esc = false;
  const pad = () => '  '.repeat(Math.min(Math.max(0, indent), 12));
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) { out += c; if (esc) esc = false; else if (c === '\\\\') esc = true; else if (c === inStr) inStr = null; continue; }
    if (c === '"' || c === "'" || c === '\`') { inStr = c; out += c; continue; }
    if (c === '{' || c === '[') { indent++; out += c + '\\n' + pad(); continue; }
    if (c === '}' || c === ']') { indent = Math.max(0, indent - 1); out += '\\n' + pad() + c; continue; }
    if (c === ';') { out += ';\\n' + pad(); continue; }
    out += c;
  }
  return out;
}

const WIN_LINES = 160;
let assets = [];
let report = null;
let activeIdx = 0;
let beautify = false;
let editMode = false;
let winStart = 1;
let focusLine = 1;

const listEl = document.getElementById('fileList');
const fileFilterEl = document.getElementById('fileFilter');
const codeEl = document.getElementById('codeView');
const editorEl = document.getElementById('editor');
const bugBarEl = document.getElementById('bugBar');
const pagerEl = document.getElementById('pager');
const toggleBtn = document.getElementById('toggleBeautify');
const modeBtn = document.getElementById('toggleMode');
const rerunBtn = document.getElementById('rerunBtn');
const filterEl = document.getElementById('filterInput');

function getActiveFindings(asset) {
  if (!report || !asset) return [];
  return (report.findings || []).filter((f) => !f.suppressed && f.file === asset.name).sort((a, b) => a.line - b.line);
}

function renderBugBar(asset) {
  bugBarEl.textContent = '';
  const list = getActiveFindings(asset);
  if (!list.length) { bugBarEl.classList.add('hidden'); return; }
  bugBarEl.classList.remove('hidden');
  list.slice(0, 15).forEach((f) => {
    const b = document.createElement('button');
    b.className = 'bug-chip';
    b.textContent = 'L' + f.line + ' · ' + f.title;
    b.addEventListener('click', () => {
      focusLine = f.line;
      beautify = false;
      toggleBtn.textContent = 'Beautify: OFF';
      winStart = Math.max(1, f.line - 15);
      renderCode();
    });
    bugBarEl.appendChild(b);
  });
}

function renderCode() {
  const asset = assets[activeIdx];
  if (!asset) { codeEl.textContent = 'No scripts captured yet. Run Scan Tab first.'; return; }
  renderBugBar(asset);
  if (editMode) {
    codeEl.classList.add('hidden');
    editorEl.classList.remove('hidden');
    rerunBtn.classList.remove('hidden');
    editorEl.value = asset.content || '';
    pagerEl.textContent = 'Edit mode — changes are analyzed 100% locally.';
    return;
  }
  codeEl.classList.remove('hidden');
  editorEl.classList.add('hidden');
  rerunBtn.classList.add('hidden');

  const raw = asset.content || '';
  const text = (beautify && raw.length <= 1500000) ? simpleBeautify(raw) : raw;
  const q = filterEl.value.trim().toLowerCase();
  const bugLines = new Set(beautify ? [] : getActiveFindings(asset).map((f) => f.line));
  const lines = text.split('\\n');
  const start = Math.max(1, Math.min(winStart, Math.max(1, lines.length - WIN_LINES + 1)));
  const end = Math.min(lines.length, start + WIN_LINES - 1);

  codeEl.textContent = '';
  for (let i = start - 1; i < end; i++) {
    const ln = i + 1;
    const contentLine = lines[i] || '';
    if (q && !contentLine.toLowerCase().includes(q)) continue;
    const row = document.createElement('div');
    row.className = 'line' + (bugLines.has(ln) || ln === focusLine ? ' bug' : '');
    const lnEl = document.createElement('span');
    lnEl.className = 'ln';
    lnEl.textContent = String(ln);
    const txtEl = document.createElement('span');
    txtEl.className = 'txt';
    txtEl.textContent = contentLine.length > 600 ? contentLine.slice(0, 580) + '… [truncated visually]' : contentLine;
    row.appendChild(lnEl);
    row.appendChild(txtEl);
    codeEl.appendChild(row);
  }

  pagerEl.textContent = '';
  const info = document.createElement('span');
  info.textContent = 'Lines ' + start + '–' + end + ' of ' + lines.length + ' · ' + ((asset.sizeBytes || raw.length) / 1024).toFixed(1) + ' KB';
  pagerEl.appendChild(info);
  const btns = document.createElement('div');
  const prev = document.createElement('button');
  prev.className = 'tool'; prev.textContent = 'Prev'; prev.disabled = start <= 1;
  prev.addEventListener('click', () => { winStart = Math.max(1, start - WIN_LINES); renderCode(); });
  const next = document.createElement('button');
  next.className = 'tool'; next.textContent = 'Next'; next.disabled = end >= lines.length;
  next.addEventListener('click', () => { winStart = start + WIN_LINES; renderCode(); });
  btns.appendChild(prev); btns.appendChild(next);
  pagerEl.appendChild(btns);
}

function renderList() {
  listEl.textContent = '';
  const q = fileFilterEl.value.trim().toLowerCase();
  assets.forEach((a, idx) => {
    if (q && !String(a.name || '').toLowerCase().includes(q)) return;
    const count = getActiveFindings(a).length;
    const btn = document.createElement('button');
    btn.className = 'file' + (idx === activeIdx ? ' active' : '');
    const nameDiv = document.createElement('div');
    nameDiv.textContent = a.name + (count ? ' (' + count + ')' : '');
    const metaDiv = document.createElement('div');
    metaDiv.className = 'meta';
    metaDiv.textContent = (a.kind || 'file') + ' · ' + (((a.sizeBytes || (a.content || '').length) / 1024).toFixed(1)) + ' KB · L' + (a.depth || 0) + (a.truncated ? ' · partial' : '');
    btn.appendChild(nameDiv);
    btn.appendChild(metaDiv);
    btn.addEventListener('click', () => { activeIdx = idx; winStart = 1; focusLine = 1; editMode = false; renderList(); renderCode(); });
    listEl.appendChild(btn);
  });
}

toggleBtn.addEventListener('click', () => { beautify = !beautify; toggleBtn.textContent = 'Beautify: ' + (beautify ? 'ON' : 'OFF'); renderCode(); });
modeBtn.addEventListener('click', () => { editMode = !editMode; modeBtn.textContent = editMode ? 'Preview Mode' : 'Edit Mode'; renderCode(); });
rerunBtn.addEventListener('click', () => {
  const asset = assets[activeIdx];
  if (!asset) return;
  asset.content = editorEl.value;
  asset.sizeBytes = editorEl.value.length;
  report = window.__LensAuditAnalyzer.analyzeBundle(report?.targetUrl || location.href, assets, report?.thirdParty || [], report?.storageKeyNames || []);
  chrome.runtime.sendMessage({ type: 'SAVE_REPORT_AND_ASSETS', report, assets });
  editMode = false; modeBtn.textContent = 'Edit Mode';
  renderList(); renderCode();
});
document.getElementById('prevBug').addEventListener('click', () => {
  const list = getActiveFindings(assets[activeIdx]);
  if (!list.length) return;
  const idx = Math.max(0, list.findIndex((f) => f.line >= focusLine));
  const next = list[(idx - 1 + list.length) % list.length];
  focusLine = next.line; winStart = Math.max(1, next.line - 15); renderCode();
});
document.getElementById('nextBug').addEventListener('click', () => {
  const list = getActiveFindings(assets[activeIdx]);
  if (!list.length) return;
  const idx = Math.max(0, list.findIndex((f) => f.line > focusLine));
  const next = list[idx >= 0 ? idx : 0];
  focusLine = next.line; winStart = Math.max(1, next.line - 15); renderCode();
});
document.getElementById('saveFile').addEventListener('click', () => {
  const a = assets[activeIdx]; if (!a) return;
  const blob = new Blob([a.content || ''], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a'); link.href = url; link.download = a.name.replace(/[^\\w.-]+/g, '_'); link.click();
  URL.revokeObjectURL(url);
});
filterEl.addEventListener('input', renderCode);
fileFilterEl.addEventListener('input', renderList);

Promise.all([
  new Promise((r) => chrome.runtime.sendMessage({ type: 'GET_LATEST_REPORT' }, (res) => r(res?.report || null))),
  new Promise((r) => chrome.runtime.sendMessage({ type: 'GET_LATEST_ASSETS' }, (res) => r(res?.assets || []))),
]).then(([rep, list]) => {
  report = rep;
  assets = list;
  renderList();
  renderCode();
});
`;

const README_MD = `# LensAudit Chrome Extension v3.0 (Manifest V3)

Enterprise-grade passive, local-first JavaScript reconnaissance & Web2/Web3 security auditor.

## What's New in v3.0
- **Recursive Depth-3 Crawler**: Automatically follows referenced JS/TS/CSS/XML/JSON/\`.env\`/source map files from HTML *and* nested JS chunks (\`import()\`, \`require()\`, \`importScripts()\`, webpack/vite/next chunk refs, CSS \`@import\`/\`url()\`, \`sourceMappingURL\`).
- **Large-File Support (No 600 KB / 80 KB Truncation)**: Up to **12 MB HTML**, **10 MB per JS/asset file**, **50 MB total budget**, **45 files**, powered by \`O(log L)\` binary-search line indexing and **IndexedDB** storage (\`idb.js\`).
- **Built-in Lightweight Code Editor & Bug Context Viewer**: File tree with depth badges (\`L0\`–\`L3\`), windowed rendering for 10 MB+ files, clickable bug jump strip (\`Prev Bug\` / \`Next Bug\`), inline edit mode with **Save & Re-analyze**, beautify toggle, search, and download.
- **Privacy-First On-Demand Architecture**: Zero external servers, zero telemetry, minimal permissions (\`activeTab\`, \`scripting\`, \`storage\`, \`downloads\`, \`sidePanel\`).

## How to Install in Chrome
1. Extract this ZIP archive into a local folder.
2. Open Chrome and navigate to \`chrome://extensions\`.
3. Enable **Developer mode** in the top-right corner.
4. Click **Load unpacked** and select the extracted folder.
5. Open any website you are authorized to review, click the **LensAudit** icon, and press **Scan Tab**.

## Scope Note
LensAudit performs passive static analysis only. It does **not** send exploitation payloads, brute-force OTPs/logins, fuzz endpoints, or probe hidden files (\`.env\`, \`.git\`, etc.).
`;

export function getExtensionFiles(): ExtensionFile[] {
  return [
    { path: 'manifest.json', description: 'Manifest V3 configuration (v3.0) with Side Panel & minimal permissions', language: 'json', content: MANIFEST_JSON },
    { path: 'idb.js', description: 'IndexedDB storage helper supporting multi-MB captured assets & reports', language: 'javascript', content: IDB_JS },
    { path: 'background.js', description: 'Local service worker handling recursive scans, badge counter, overlay & IndexedDB', language: 'javascript', content: BACKGROUND_JS },
    { path: 'analyzer.js', description: 'Self-contained Web2/Web3 analyzer with binary-search line index, entropy, params & libraries', language: 'javascript', content: ANALYZER_JS },
    { path: 'content.js', description: 'Recursive BFS depth-3 DOM, JS/TS/CSS/XML & Performance resource collector (up to 50 MB)', language: 'javascript', content: CONTENT_JS },
    { path: 'overlay.js', description: 'Isolated Shadow DOM on-page overlay viewer (safe textContent APIs)', language: 'javascript', content: OVERLAY_JS },
    { path: 'popup.html', description: 'Extension popup UI layout', language: 'html', content: POPUP_HTML },
    { path: 'popup.css', description: 'Shared popup & side panel styling', language: 'css', content: POPUP_CSS },
    { path: 'popup.js', description: 'Popup actions for Scan, Overlay, Side Panel, Code Editor & exports', language: 'javascript', content: POPUP_JS },
    { path: 'sidepanel.html', description: 'Chrome Side Panel layout', language: 'html', content: SIDEPANEL_HTML },
    { path: 'sidepanel.js', description: 'Chrome Side Panel controller synced with IndexedDB scan storage', language: 'javascript', content: SIDEPANEL_JS },
    { path: 'viewer.html', description: 'Built-in lightweight code editor & bug context viewer UI', language: 'html', content: VIEWER_HTML },
    { path: 'viewer.js', description: 'Windowed multi-MB code viewer, bug jumper, live editor & re-analyzer', language: 'javascript', content: VIEWER_JS },
    { path: 'report.html', description: 'Printable standalone report viewer', language: 'html', content: REPORT_HTML },
    { path: 'report.js', description: 'Safe DOM renderer for full audit report', language: 'javascript', content: REPORT_JS },
    { path: 'README.md', description: 'Installation and usage documentation (v3.0)', language: 'markdown', content: README_MD },
  ];
}

async function generatePngIconBlob(size: number): Promise<Uint8Array> {
  if (typeof document !== 'undefined') {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#1D4ED8';
      ctx.beginPath();
      const r = Math.round(size * 0.22);
      ctx.roundRect(0, 0, size, size, r);
      ctx.fill();

      ctx.strokeStyle = '#FFFFFF';
      ctx.lineWidth = Math.max(1.5, size * 0.09);
      const cx = size * 0.45;
      const cy = size * 0.45;
      const rad = size * 0.24;
      ctx.beginPath();
      ctx.arc(cx, cy, rad, 0, Math.PI * 2);
      ctx.stroke();

      ctx.beginPath();
      ctx.moveTo(cx + rad * 0.7, cy + rad * 0.7);
      ctx.lineTo(size * 0.8, size * 0.8);
      ctx.stroke();

      const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/png'));
      if (blob) {
        return new Uint8Array(await blob.arrayBuffer());
      }
    }
  }
  // Minimal valid 1x1 blue PNG fallback if canvas is unavailable
  const fallbackBase64 =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPj/HwADBwIAMCbHYQAAAABJRU5ErkJggg==';
  const binary = atob(fallbackBase64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function buildExtensionZip(): Promise<Blob> {
  const zip = new JSZip();
  for (const file of getExtensionFiles()) {
    zip.file(file.path, file.content);
  }
  zip.file('icons/icon16.png', await generatePngIconBlob(16));
  zip.file('icons/icon48.png', await generatePngIconBlob(48));
  zip.file('icons/icon128.png', await generatePngIconBlob(128));
  return zip.generateAsync({ type: 'blob' });
}
