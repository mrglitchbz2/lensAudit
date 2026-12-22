import * as acorn from 'acorn';
import * as walk from 'acorn-walk';
import type { AnalyzedAsset, Finding, ReconstructedRequest } from './types';
import { buildCurlTemplate } from './extractors';

export interface AstAnalysisResult {
  parsedSuccessfully: boolean;
  findings: Finding[];
  requests: ReconstructedRequest[];
}

interface AnyNode {
  type: string;
  start: number;
  end: number;
  loc?: { start: { line: number; column: number } };
  [key: string]: unknown;
}

const TAINT_SOURCE_RE =
  /\b(?:location\.search|location\.hash|location\.href|URLSearchParams|document\.referrer|document\.cookie|event\.data|window\.name)\b/;

function sliceNode(content: string, node: AnyNode): string {
  return content.slice(Math.max(0, node.start), Math.min(content.length, node.end));
}

function getLineSnippet(content: string, line: number): string {
  const lines = content.split('\n');
  return (lines[line - 1] ?? '').trim().slice(0, 180);
}

function getStaticString(node: AnyNode | undefined): string | null {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && Array.isArray(node.quasis)) {
    const quasis = node.quasis as AnyNode[];
    const exprs = (node.expressions as AnyNode[]) ?? [];
    if (exprs.length === 0 && quasis[0]) {
      const val = quasis[0].value as { cooked?: string; raw?: string } | undefined;
      return val?.cooked ?? val?.raw ?? null;
    }
    let out = '';
    for (let i = 0; i < quasis.length; i++) {
      const qv = quasis[i].value as { raw?: string } | undefined;
      out += qv?.raw ?? '';
      if (i < exprs.length) out += `\${param${i + 1}}`;
    }
    return out;
  }
  return null;
}

function getObjectKeys(node: AnyNode | undefined): string[] {
  if (!node || node.type !== 'ObjectExpression' || !Array.isArray(node.properties)) return [];
  const keys: string[] = [];
  for (const p of node.properties as AnyNode[]) {
    if (p.type !== 'Property') continue;
    const keyNode = p.key as AnyNode | undefined;
    if (!keyNode) continue;
    if (keyNode.type === 'Identifier' && typeof keyNode.name === 'string') keys.push(keyNode.name);
    else if (keyNode.type === 'Literal' && typeof keyNode.value === 'string') keys.push(keyNode.value);
  }
  return keys;
}

function getObjectStringMap(node: AnyNode | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!node || node.type !== 'ObjectExpression' || !Array.isArray(node.properties)) return out;
  for (const p of node.properties as AnyNode[]) {
    if (p.type !== 'Property') continue;
    const keyNode = p.key as AnyNode | undefined;
    const valNode = p.value as AnyNode | undefined;
    if (!keyNode || !valNode) continue;
    const k =
      keyNode.type === 'Identifier' && typeof keyNode.name === 'string'
        ? keyNode.name
        : keyNode.type === 'Literal' && typeof keyNode.value === 'string'
          ? keyNode.value
          : null;
    if (!k) continue;
    const v = getStaticString(valNode) ?? '<dynamic>';
    out[k] = /authorization|cookie|x-api-key|token/i.test(k) ? '[REDACTED]' : v;
  }
  return out;
}

function tryParseAst(code: string): AnyNode | null {
  try {
    return acorn.parse(code, {
      ecmaVersion: 'latest',
      sourceType: 'module',
      locations: true,
      allowHashBang: true,
      allowReturnOutsideFunction: true,
      allowAwaitOutsideFunction: true,
    }) as unknown as AnyNode;
  } catch {
    try {
      return acorn.parse(code, {
        ecmaVersion: 'latest',
        sourceType: 'script',
        locations: true,
        allowHashBang: true,
      }) as unknown as AnyNode;
    } catch {
      return null;
    }
  }
}

export function analyzeJavaScriptAst(asset: AnalyzedAsset): AstAnalysisResult {
  const findings: Finding[] = [];
  const requests: ReconstructedRequest[] = [];
  const content = asset.content || '';
  if (!content || content.length > 2_000_000) {
    return { parsedSuccessfully: false, findings, requests };
  }

  const ast = tryParseAst(content);
  if (!ast) {
    return { parsedSuccessfully: false, findings, requests };
  }

  const taintedIdentifiers = new Set<string>();
  const seenKey = new Set<string>();

  const pushFinding = (f: Omit<Finding, 'id' | 'status'>) => {
    const k = `${f.ruleId}:${f.file}:${f.line}`;
    if (seenKey.has(k)) return;
    seenKey.add(k);
    findings.push({
      ...f,
      id: `ast-${findings.length}-${f.line}-${f.ruleId}`,
      analysisEngine: 'ast',
      status: 'open',
    });
  };

  // Pass 1: Collect simple variable bindings assigned from known untrusted DOM sources
  walk.simple(ast as unknown as acorn.Node, {
    VariableDeclarator(rawNode: acorn.Node) {
      const node = rawNode as unknown as AnyNode;
      const id = node.id as AnyNode | undefined;
      const init = node.init as AnyNode | undefined;
      if (id?.type === 'Identifier' && typeof id.name === 'string' && init) {
        const initText = sliceNode(content, init);
        if (TAINT_SOURCE_RE.test(initText)) {
          taintedIdentifiers.add(id.name);
        }
      }
    },
  });

  const isTaintedExpression = (node: AnyNode | undefined): string | null => {
    if (!node) return null;
    const text = sliceNode(content, node);
    const directMatch = TAINT_SOURCE_RE.exec(text);
    if (directMatch) return directMatch[0];
    for (const id of taintedIdentifiers) {
      const re = new RegExp(`\\b${id}\\b`);
      if (re.test(text)) return `variable(${id})`;
    }
    return null;
  };

  // Pass 2: Inspect AST call sites, assignments, message handlers, and Web3 RPC calls
  walk.simple(ast as unknown as acorn.Node, {
    AssignmentExpression(rawNode: acorn.Node) {
      const node = rawNode as unknown as AnyNode;
      const left = node.left as AnyNode | undefined;
      const right = node.right as AnyNode | undefined;
      if (!left || !right) return;

      const line = node.loc?.start.line ?? 1;

      if (left.type === 'MemberExpression') {
        const prop = left.property as AnyNode | undefined;
        const propName = prop?.type === 'Identifier' ? String(prop.name) : prop?.type === 'Literal' ? String(prop.value) : '';

        // innerHTML / outerHTML with AST taint analysis
        if (propName === 'innerHTML' || propName === 'outerHTML') {
          if (right.type === 'Literal' && typeof right.value === 'string' && !/[<>]/.test(right.value)) {
            return; // Zero false positive on plain literal
          }
          const rightText = sliceNode(content, right);
          if (/DOMPurify\.sanitize\s*\(/i.test(rightText)) return;
          const taint = isTaintedExpression(right);
          pushFinding({
            ruleId: taint ? 'AST-XSS-TAINT' : 'AST-XSS-001',
            title: taint
              ? `AST taint flow to ${propName} from ${taint}`
              : `Dynamic ${propName} assignment (AST verified)`,
            severity: taint ? 'critical' : 'high',
            confidence: taint ? 'high' : 'medium',
            confidenceScore: taint ? 94 : 74,
            category: taint ? 'DOM XSS Taint Flow' : 'DOM XSS Sink',
            coverageIds: ['xss'],
            scope: 'shared',
            file: asset.name,
            line,
            evidenceMasked: getLineSnippet(content, line),
            taintFlow: taint ? `${taint} -> .${propName}` : undefined,
            standardRef: 'OWASP A03:2021 · CWE-79',
            description: taint
              ? `AST analysis traced untrusted client input (${taint}) flowing into a raw HTML sink (.${propName}).`
              : `Non-literal expression assigned to .${propName}. Verify sanitization if any part can be influenced externally.`,
            remediation: 'Use textContent or React/framework text rendering. Sanitize required HTML with DOMPurify.',
            secureExample: 'element.textContent = untrustedValue;',
          });
        }

        // Open redirect / location.href taint check
        const objText = left.object ? sliceNode(content, left.object as AnyNode) : '';
        if (propName === 'href' && /location/i.test(objText)) {
          const taint = isTaintedExpression(right);
          if (taint) {
            pushFinding({
              ruleId: 'AST-REDIR-TAINT',
              title: `AST taint flow to location.href from ${taint}`,
              severity: 'high',
              confidence: 'high',
              confidenceScore: 88,
              category: 'Open Redirect Taint Flow',
              coverageIds: ['open-redirect', 'xss'],
              scope: 'web2',
              file: asset.name,
              line,
              evidenceMasked: getLineSnippet(content, line),
              taintFlow: `${taint} -> location.href`,
              standardRef: 'OWASP A01:2021 · CWE-601',
              description: `Untrusted input (${taint}) controls browser navigation via location.href, risking open redirect or javascript: URL execution.`,
              remediation: 'Validate redirects strictly against relative paths starting with a single "/" or an allowlist of HTTPS origins.',
              secureExample: 'if (next.startsWith("/") && !next.startsWith("//")) location.assign(next);',
            });
          }
        }
      }
    },

    CallExpression(rawNode: acorn.Node) {
      const node = rawNode as unknown as AnyNode;
      const callee = node.callee as AnyNode | undefined;
      const args = (node.arguments as AnyNode[]) ?? [];
      if (!callee) return;
      const line = node.loc?.start.line ?? 1;

      // eval(...) with non-literal argument
      if (callee.type === 'Identifier' && callee.name === 'eval' && args[0]) {
        const taint = isTaintedExpression(args[0]);
        pushFinding({
          ruleId: 'AST-EVAL-001',
          title: taint ? `eval() invoked with tainted input (${taint})` : 'Dynamic eval() call site (AST)',
          severity: taint ? 'critical' : 'high',
          confidence: 'high',
          confidenceScore: taint ? 95 : 85,
          category: 'Code Execution Sink',
          coverageIds: ['cmd-rce', 'xss'],
          scope: 'shared',
          file: asset.name,
          line,
          evidenceMasked: getLineSnippet(content, line),
          taintFlow: taint ? `${taint} -> eval()` : undefined,
          standardRef: 'OWASP A03:2021 · CWE-94',
          description: 'AST confirmed a direct call to eval(). Dynamic evaluation increases injection blast radius and breaks strict CSP.',
          remediation: 'Replace eval() with JSON.parse() or a safe non-executing parser.',
        });
      }

      if (callee.type === 'MemberExpression') {
        const prop = callee.property as AnyNode | undefined;
        const propName = prop?.type === 'Identifier' ? String(prop.name) : '';
        const objText = callee.object ? sliceNode(content, callee.object as AnyNode) : '';

        // Smart postMessage origin-check AST audit (avoids false positive if event.origin IS verified!)
        if (propName === 'addEventListener' && getStaticString(args[0]) === 'message' && args[1]) {
          const handlerText = sliceNode(content, args[1]);
          const checksOrigin = /\borigin\b/.test(handlerText) && /(?:!==|===|includes\s*\(|has\s*\(|match\s*\(|startsWith\s*\()/.test(handlerText);
          if (!checksOrigin) {
            pushFinding({
              ruleId: 'AST-PM-001',
              title: 'postMessage listener lacks event.origin validation (AST verified)',
              severity: 'high',
              confidence: 'high',
              confidenceScore: 86,
              category: 'postMessage Security',
              coverageIds: ['dom-vulns'],
              scope: 'shared',
              file: asset.name,
              line,
              evidenceMasked: getLineSnippet(content, line),
              standardRef: 'CWE-345 · Cross-Origin Messaging',
              description:
                'AST inspection of the message event handler body found no event.origin allowlist check. Any window or iframe can dispatch messages to this listener.',
              remediation:
                'Verify event.origin strictly against an exact trusted origin allowlist before reading event.data.',
              secureExample: 'if (event.origin !== "https://trusted.example.com") return;',
            });
          }
        }

        // fetch(url, options) HTTP request reconstruction
        if (propName === 'fetch' || (callee.type === 'MemberExpression' && objText === 'window' && propName === 'fetch')) {
          const url = getStaticString(args[0]);
          if (url) {
            const opts = args[1];
            let method = 'GET';
            let headers: Record<string, string> = {};
            let bodyKeys: string[] = [];
            if (opts?.type === 'ObjectExpression' && Array.isArray(opts.properties)) {
              for (const p of opts.properties as AnyNode[]) {
                const k = (p.key as AnyNode | undefined)?.name as string | undefined;
                const v = p.value as AnyNode | undefined;
                if (k === 'method') method = (getStaticString(v) || 'GET').toUpperCase();
                if (k === 'headers') headers = getObjectStringMap(v);
                if (k === 'body') {
                  if (v?.type === 'CallExpression' && Array.isArray(v.arguments) && v.arguments[0]) {
                    bodyKeys = getObjectKeys(v.arguments[0] as AnyNode);
                  } else {
                    bodyKeys = getObjectKeys(v);
                  }
                }
              }
            }
            const authDetected = Object.keys(headers).some((hk) => /authorization|x-api-key|cookie/i.test(hk));
            requests.push({
              id: `req-${requests.length}-${line}`,
              method,
              url,
              source: 'ast-fetch',
              sourceFile: asset.name,
              line,
              headers,
              bodyKeys,
              curlTemplate: buildCurlTemplate(method, url, headers, bodyKeys),
              authDetected,
              notes: 'Reconstructed from fetch() call site via AST analysis.',
            });
          }
        }

        // axios.get/post/put/patch/delete reconstruction
        if (objText === 'axios' && /^(get|post|put|patch|delete|request)$/i.test(propName)) {
          const url = getStaticString(args[0]);
          if (url) {
            const method = propName.toUpperCase() === 'REQUEST' ? 'GET' : propName.toUpperCase();
            const bodyKeys = ['POST', 'PUT', 'PATCH'].includes(method) ? getObjectKeys(args[1]) : [];
            requests.push({
              id: `req-${requests.length}-${line}`,
              method,
              url,
              source: 'ast-axios',
              sourceFile: asset.name,
              line,
              headers: {},
              bodyKeys,
              curlTemplate: buildCurlTemplate(method, url, {}, bodyKeys),
              authDetected: false,
              notes: `Reconstructed from axios.${propName}() call site via AST analysis.`,
            });
          }
        }

        // Web3 AST check: token.approve(spender, MaxUint256)
        if (propName === 'approve' && args.length >= 2) {
          const amountText = sliceNode(content, args[1]);
          if (/MaxUint256|MAX_UINT256|0x[fF]{64}|2\s*\*\*\s*256\s*-\s*1/.test(amountText)) {
            pushFinding({
              ruleId: 'AST-W3-APPROVE',
              title: 'Unlimited ERC-20 approve() call detected in AST',
              severity: 'high',
              confidence: 'high',
              confidenceScore: 93,
              category: 'Web3 Approval Risk',
              coverageIds: ['web3-signing-permit2'],
              scope: 'web3',
              file: asset.name,
              line,
              evidenceMasked: getLineSnippet(content, line),
              standardRef: 'EIP-20 · Allowance Safety',
              description: 'AST analysis confirmed approve() is called with an unlimited allowance constant.',
              remediation: 'Request the exact token amount needed for the current transaction.',
              secureExample: 'await token.approve(spender, requiredAmount);',
            });
          }
        }

        // Web3 AST check: provider.request({ method: "eth_sign" })
        if (propName === 'request' && args[0]?.type === 'ObjectExpression') {
          const obj = getObjectStringMap(args[0]);
          if (obj.method === 'eth_sign') {
            pushFinding({
              ruleId: 'AST-W3-ETHSIGN',
              title: 'Wallet provider.request({ method: "eth_sign" }) confirmed in AST',
              severity: 'critical',
              confidence: 'high',
              confidenceScore: 97,
              category: 'Web3 Signing Risk',
              coverageIds: ['web3-signing-permit2'],
              scope: 'web3',
              file: asset.name,
              line,
              evidenceMasked: getLineSnippet(content, line),
              standardRef: 'EIP-712 · Wallet Signing Safety',
              description: 'AST verified a direct call requesting legacy blind signing via eth_sign.',
              remediation: 'Migrate to eth_signTypedData_v4 (EIP-712) so wallets show readable signing context.',
            });
          }
        }

        // XMLHttpRequest.open(method, url)
        if (propName === 'open' && args.length >= 2) {
          const m = getStaticString(args[0]);
          const u = getStaticString(args[1]);
          if (m && u && /^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$/i.test(m)) {
            requests.push({
              id: `req-${requests.length}-${line}`,
              method: m.toUpperCase(),
              url: u,
              source: 'ast-xhr',
              sourceFile: asset.name,
              line,
              headers: {},
              bodyKeys: [],
              curlTemplate: buildCurlTemplate(m.toUpperCase(), u, {}, []),
              authDetected: false,
              notes: 'Reconstructed from XMLHttpRequest.open() call site.',
            });
          }
        }
      }

      // Bare fetch(url, opts)
      if (callee.type === 'Identifier' && callee.name === 'fetch') {
        const url = getStaticString(args[0]);
        if (url) {
          const opts = args[1];
          let method = 'GET';
          let headers: Record<string, string> = {};
          let bodyKeys: string[] = [];
          if (opts?.type === 'ObjectExpression' && Array.isArray(opts.properties)) {
            for (const p of opts.properties as AnyNode[]) {
              const k = (p.key as AnyNode | undefined)?.name as string | undefined;
              const v = p.value as AnyNode | undefined;
              if (k === 'method') method = (getStaticString(v) || 'GET').toUpperCase();
              if (k === 'headers') headers = getObjectStringMap(v);
              if (k === 'body') {
                if (v?.type === 'CallExpression' && Array.isArray(v.arguments) && v.arguments[0]) {
                  bodyKeys = getObjectKeys(v.arguments[0] as AnyNode);
                } else {
                  bodyKeys = getObjectKeys(v);
                }
              }
            }
          }
          const authDetected = Object.keys(headers).some((hk) => /authorization|x-api-key|cookie/i.test(hk));
          requests.push({
            id: `req-${requests.length}-${line}`,
            method,
            url,
            source: 'ast-fetch',
            sourceFile: asset.name,
            line,
            headers,
            bodyKeys,
            curlTemplate: buildCurlTemplate(method, url, headers, bodyKeys),
            authDetected,
            notes: 'Reconstructed from fetch() call site via AST analysis.',
          });
        }
      }
    },
  });

  return { parsedSuccessfully: true, findings, requests };
}
