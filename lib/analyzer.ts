import { analyzeJavaScriptAst } from './astAnalyzer';
import { analyzeEvmBytecode, extractBytecodeHex } from './bytecodeAnalyzer';
import {
  evaluateFindingFalsePositive,
  evaluateSecretCandidate,
} from './entropy';
import {
  extractNextRoutes,
  extractSubdomains,
  parseHarAssets,
  parseSourceMaps,
} from './extractors';
import {
  applyCustomRules,
  detectDependencyConfusionHints,
  extractInterestingParams,
  fingerprintJsLibraries,
} from './jsRecon';
import {
  buildLineIndex,
  offsetToLineCol,
  splitIntoOverlappingChunks,
} from './largeFileScanner';
import { categorizeEndpointGroup } from './recursiveCrawler';
import type {
  AnalyzedAsset,
  AssetKind,
  BytecodeAnalysisResult,
  CustomRule,
  EndpointEntry,
  Finding,
  HeaderAuditItem,
  ReconstructedRequest,
  ResponseHeadersMap,
  ScanReport,
  ScanSummary,
  SensitiveMatch,
  Severity,
  ThirdPartyResource,
} from './types';

function createId(prefix: string, idx: number, extra = ''): string {
  const hashInput = `${prefix}:${idx}:${extra}`;
  let h = 2166136261;
  for (let i = 0; i < hashInput.length; i++) {
    h ^= hashInput.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `${prefix}-${(h >>> 0).toString(16)}`;
}

export function maskSecret(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 6) {
    return '•'.repeat(Math.max(trimmed.length, 4));
  }
  if (trimmed.length <= 12) {
    return `${trimmed.slice(0, 2)}${'•'.repeat(trimmed.length - 4)}${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 4)}${'•'.repeat(Math.min(12, trimmed.length - 8))}${trimmed.slice(-4)}`;
}

export function detectAssetKind(fileName: string, contentType = ''): AssetKind {
  const lower = fileName.toLowerCase();
  const ct = contentType.toLowerCase();
  if (lower.endsWith('.map')) return 'sourcemap';
  if (lower.endsWith('.bin') || lower.endsWith('.bytecode')) return 'bytecode';
  if (lower.endsWith('.html') || lower.endsWith('.htm') || ct.includes('text/html')) return 'html';
  if (
    lower.endsWith('.js') ||
    lower.endsWith('.mjs') ||
    lower.endsWith('.cjs') ||
    lower.endsWith('.jsx') ||
    lower.endsWith('.ts') ||
    lower.endsWith('.tsx') ||
    ct.includes('javascript')
  ) {
    return 'javascript';
  }
  if (lower.endsWith('.css') || lower.endsWith('.scss') || lower.endsWith('.less') || ct.includes('text/css')) return 'css';
  if (lower.endsWith('.har')) return 'har';
  if (lower.endsWith('.json') || lower.endsWith('.webmanifest') || ct.includes('application/json')) return 'json';
  if (lower.endsWith('.sol') || lower.endsWith('.vy')) return 'solidity';
  if (lower.endsWith('.env') || lower.startsWith('.env') || lower.includes('/.env') || /\.env\.[a-z0-9-]+$/i.test(lower)) return 'env';
  if (lower.endsWith('.xml') || lower.endsWith('.svg') || ct.includes('xml')) return 'xml';
  if (lower.endsWith('.yaml') || lower.endsWith('.yml') || lower.endsWith('.toml')) return 'yaml';
  if (lower.endsWith('.graphql') || lower.endsWith('.gql')) return 'text';
  if (lower.endsWith('.ini') || lower.endsWith('.conf') || lower.endsWith('.config') || lower.endsWith('.properties')) return 'env';
  if (lower === 'headers.txt' || lower === 'response-headers') return 'headers';
  return 'text';
}

function tryDecodeJwtHeader(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split('.');
    if (parts.length < 2) return null;
    const base64 = parts[0].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
    let jsonStr = '';
    if (typeof atob === 'function') {
      jsonStr = atob(padded);
    } else if (typeof Buffer !== 'undefined') {
      jsonStr = Buffer.from(padded, 'base64').toString('utf8');
    } else {
      return null;
    }
    const parsed = JSON.parse(jsonStr);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function extractHostname(urlStr: string): string | null {
  try {
    if (urlStr.startsWith('//')) {
      return new URL(`https:${urlStr}`).hostname.toLowerCase();
    }
    return new URL(urlStr).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function categorizeDomain(domain: string): ThirdPartyResource['category'] {
  const d = domain.toLowerCase();
  if (/walletconnect|metamask|coinbase|rainbow|wagmi|alchemy|infura|quicknode|ankr|etherscan|moralis|thirdweb/.test(d)) {
    return 'wallet-provider';
  }
  if (/stripe|paypal|razorpay|checkout|adyen|braintree|plaid/.test(d)) {
    return 'payment';
  }
  if (/fonts\.googleapis|fonts\.gstatic|typekit|fontawesome/.test(d)) {
    return 'fonts';
  }
  if (/googletagmanager|google-analytics|segment|mixpanel|amplitude|hotjar|posthog|plausible|sentry|datadog|intercom/.test(d)) {
    return 'analytics';
  }
  if (/cdn|jsdelivr|unpkg|cdnjs|cloudfront|akamai|fastly|gstatic|cloudflare/.test(d)) {
    return 'cdn';
  }
  if (/api\.|graphql|auth0|clerk|firebase|supabase/.test(d)) {
    return 'api-service';
  }
  return 'other';
}

interface PatternRule {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: 'high' | 'medium' | 'low';
  category: string;
  coverageIds: string[];
  scope: 'web2' | 'web3' | 'shared';
  kinds: AssetKind[];
  regex: RegExp;
  isSecret?: boolean;
  strongSecretFormat?: boolean;
  standardRef: string;
  description: string;
  remediation: string;
  secureExample?: string;
}

const STATIC_RULES: PatternRule[] = [
  {
    ruleId: 'LA-XSS-001',
    title: 'Unsafe innerHTML / outerHTML DOM assignment',
    severity: 'high',
    confidence: 'medium',
    category: 'DOM XSS Sink',
    coverageIds: ['xss'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /\.\s*(innerHTML|outerHTML)\s*=\s*(?!['"]\s*['"])/g,
    standardRef: 'OWASP A03:2021 · CWE-79',
    description:
      'Assigning dynamic strings to innerHTML or outerHTML can execute injected markup or event handlers if any portion originates from untrusted input.',
    remediation:
      'Use textContent or safe framework rendering instead. When rich HTML is strictly required, sanitize first with DOMPurify using a narrow tag allowlist.',
    secureExample: 'el.textContent = userDisplayName;',
  },
  {
    ruleId: 'LA-XSS-002',
    title: 'React dangerouslySetInnerHTML or Vue v-html usage',
    severity: 'medium',
    confidence: 'medium',
    category: 'DOM XSS Sink',
    coverageIds: ['xss'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /\b(dangerouslySetInnerHTML|v-html)\b/g,
    standardRef: 'OWASP A03:2021 · CWE-79',
    description:
      'Raw HTML injection APIs bypass framework escaping guarantees. Verify that input is strictly sanitized or constant markup.',
    remediation:
      'Render plain JSX/template bindings where possible, or wrap input with DOMPurify.sanitize(html) before rendering.',
    secureExample: '<div>{safePlainText}</div>',
  },
  {
    ruleId: 'LA-XSS-003',
    title: 'Legacy document.write / insertAdjacentHTML sink',
    severity: 'high',
    confidence: 'medium',
    category: 'DOM XSS Sink',
    coverageIds: ['xss'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /\b(document\.write(?:ln)?|insertAdjacentHTML)\s*\(/g,
    standardRef: 'OWASP A03:2021 · CWE-79',
    description:
      'document.write and insertAdjacentHTML parse strings directly as HTML and frequently lead to DOM-based XSS when concatenated with dynamic values.',
    remediation: 'Construct elements with document.createElement() and assign text via textContent.',
    secureExample: 'const p = document.createElement("p"); p.textContent = msg; root.appendChild(p);',
  },
  {
    ruleId: 'LA-RCE-001',
    title: 'Dynamic code evaluation via eval() or new Function()',
    severity: 'high',
    confidence: 'high',
    category: 'Code Execution Sink',
    coverageIds: ['cmd-rce', 'xss'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /(?:^|[^\w$.])(eval\s*\(|new\s+Function\s*\()/gm,
    standardRef: 'OWASP A03:2021 · CWE-94',
    description:
      'eval() and new Function() compile and execute arbitrary JavaScript strings, expanding XSS or injection risks and blocking strict CSP policies.',
    remediation: 'Replace dynamic evaluation with JSON.parse(), safe expression parsers, or explicit lookup tables.',
    secureExample: 'const config = JSON.parse(rawJson);',
  },
  {
    ruleId: 'LA-RCE-002',
    title: 'Shell command execution pattern in source',
    severity: 'high',
    confidence: 'medium',
    category: 'Command Injection Review',
    coverageIds: ['cmd-rce'],
    scope: 'web2',
    kinds: ['javascript', 'text'],
    regex: /\b(child_process|execSync\s*\(|shell\s*:\s*true|os\.system\s*\(|subprocess\.Popen\s*\([^)]*shell\s*=\s*True)/g,
    standardRef: 'OWASP A03:2021 · CWE-78',
    description: 'Detected shell execution APIs or shell:true flags. Unvalidated inputs passed to shell interpreters can result in command injection.',
    remediation: 'Use argument-array execution (execFile/spawn with shell: false) and strictly allowlist permitted command arguments.',
    secureExample: 'execFile("convert", [safeInputPath, safeOutputPath], { shell: false });',
  },
  {
    ruleId: 'LA-SQL-001',
    title: 'Potential dynamic SQL query interpolation',
    severity: 'high',
    confidence: 'medium',
    category: 'SQL Injection Review',
    coverageIds: ['sqli-nosqli'],
    scope: 'web2',
    kinds: ['javascript', 'text'],
    regex: /\b(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,80}\$\{[^}]+\}/gi,
    standardRef: 'OWASP A03:2021 · CWE-89',
    description: 'Template-literal interpolation inside a SQL statement can introduce SQL injection if interpolated values come from user input.',
    remediation: 'Pass all untrusted values through parameterized placeholders ($1, ?) or an ORM query builder.',
    secureExample: 'db.query("SELECT id, name FROM users WHERE id = $1", [userId]);',
  },
  {
    ruleId: 'LA-NOSQL-001',
    title: 'MongoDB operator / $where usage in source',
    severity: 'medium',
    confidence: 'low',
    category: 'NoSQL Injection Review',
    coverageIds: ['sqli-nosqli'],
    scope: 'web2',
    kinds: ['javascript', 'json', 'text'],
    regex: /["'](\$where|\$ne|\$gt|\$gte|\$lt|\$lte|\$regex)["']\s*:/g,
    standardRef: 'OWASP A03:2021 · CWE-943',
    description: 'NoSQL query operators should never be constructed directly from unvalidated request bodies or query parameters.',
    remediation: 'Validate every filter field to an expected primitive type before assembling MongoDB queries; avoid $where.',
    secureExample: 'if (typeof req.query.email !== "string") return res.status(400).end();',
  },
  {
    ruleId: 'LA-DOM-001',
    title: 'postMessage sent with wildcard targetOrigin ("*")',
    severity: 'medium',
    confidence: 'high',
    category: 'postMessage Security',
    coverageIds: ['dom-vulns'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /\.postMessage\s*\([^,\n]+,\s*['"]\*['"]\s*\)/g,
    standardRef: 'CWE-345 · Cross-Origin Messaging',
    description: 'Broadcasting postMessage with targetOrigin "*" allows any embedded or framing origin to receive the message payload.',
    remediation: 'Always specify the exact expected recipient origin instead of "*".',
    secureExample: 'frame.contentWindow?.postMessage(payload, "https://app.example.com");',
  },
  {
    ruleId: 'LA-DOM-002',
    title: 'window message listener requires origin check verification',
    severity: 'medium',
    confidence: 'medium',
    category: 'postMessage Security',
    coverageIds: ['dom-vulns'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /addEventListener\s*\(\s*['"]message['"]/g,
    standardRef: 'CWE-345 · Cross-Origin Messaging',
    description: 'A message event listener was detected. Confirm it verifies event.origin against an exact allowlist before reading or executing commands.',
    remediation: 'Check event.origin immediately at the start of the listener and ignore unexpected senders.',
    secureExample: 'if (event.origin !== "https://trusted.example.com") return;',
  },
  {
    ruleId: 'LA-DOM-003',
    title: 'Prototype pollution vector (__proto__ / constructor.prototype)',
    severity: 'medium',
    confidence: 'medium',
    category: 'Prototype Pollution',
    coverageIds: ['dom-vulns'],
    scope: 'shared',
    kinds: ['javascript'],
    regex: /(\[[^\]]*__proto__[^\]]*\]|__proto__|constructor\s*\.\s*prototype)/g,
    standardRef: 'CWE-1321',
    description: 'References to __proto__ or constructor.prototype can indicate unsafe deep-merge logic susceptible to prototype pollution.',
    remediation: 'Block "__proto__", "constructor", and "prototype" keys when merging user objects, or store dynamic keys in a Map.',
    secureExample: 'const BLOCKED = new Set(["__proto__", "constructor", "prototype"]);',
  },
  {
    ruleId: 'LA-REDIR-001',
    title: 'Potential unvalidated redirect via location assignment',
    severity: 'medium',
    confidence: 'low',
    category: 'Open Redirect Review',
    coverageIds: ['open-redirect'],
    scope: 'web2',
    kinds: ['javascript', 'html'],
    regex: /(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*[=(]\s*[^\n;]{0,80}(?:redirect|next|returnUrl|return_to|callback|urlParams|searchParams)/gi,
    standardRef: 'CWE-601 · Open Redirect',
    description: 'Redirect targets sourced from query parameters can enable phishing redirects or OAuth token theft if not strictly validated.',
    remediation: 'Permit only relative paths starting with a single "/" (not "//") or exact matches from a trusted host allowlist.',
    secureExample: 'const safe = next.startsWith("/") && !next.startsWith("//") ? next : "/";',
  },
  {
    ruleId: 'LA-AUTH-001',
    title: 'Auth token or session reference stored in localStorage',
    severity: 'medium',
    confidence: 'medium',
    category: 'Session Storage',
    coverageIds: ['jwt-flaws', 'auth-session-2fa'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /localStorage\.setItem\s*\(\s*['"][^'"]*(token|jwt|auth|session|bearer|refresh)[^'"]*['"]/gi,
    standardRef: 'OWASP A07:2021 · CWE-522',
    description: 'Tokens stored in localStorage are accessible to any JavaScript executing on the origin, increasing the impact of XSS or supply-chain compromise.',
    remediation: 'Prefer server-managed HttpOnly, Secure cookies or keep short-lived access tokens strictly in memory.',
    secureExample: 'Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax; Path=/',
  },
  {
    ruleId: 'LA-AUTH-002',
    title: 'Client-side privilege / role flag in request or state',
    severity: 'medium',
    confidence: 'low',
    category: 'Mass Assignment & Access Control',
    coverageIds: ['mass-assignment', 'broken-access-control'],
    scope: 'web2',
    kinds: ['javascript', 'json'],
    regex: /["']?(isAdmin|is_admin|role|permissions|kycVerified|kyc_verified|accountTier)["']?\s*:\s*(?:true|['"](?:admin|superadmin|verified|owner)['"])/gi,
    standardRef: 'OWASP API3:2023 · CWE-915',
    description: 'Privileged authorization attributes appear in client-side code or payloads. Ensure the server strictly ignores client-supplied roles.',
    remediation: 'Enforce explicit server-side DTO allowlists and derive role/KYC status solely from the server database.',
    secureExample: 'const { displayName, email } = allowedUpdateSchema.parse(req.body);',
  },
  {
    ruleId: 'LA-OAUTH-001',
    title: 'OAuth implicit flow (response_type=token) detected',
    severity: 'medium',
    confidence: 'high',
    category: 'OAuth Security',
    coverageIds: ['auth-session-2fa'],
    scope: 'web2',
    kinds: ['javascript', 'html', 'json'],
    regex: /response_type\s*=\s*['"]?token\b/gi,
    standardRef: 'OAuth 2.0 Security BCP (RFC 9700)',
    description: 'The legacy OAuth implicit flow exposes access tokens in URL fragments, referrer headers, and browser history.',
    remediation: 'Migrate to Authorization Code flow with PKCE (code_challenge_method=S256).',
    secureExample: 'response_type=code&code_challenge_method=S256&state=<random>',
  },
  {
    ruleId: 'LA-SSRF-001',
    title: 'Cloud metadata IP address (169.254.169.254) reference',
    severity: 'high',
    confidence: 'high',
    category: 'SSRF Exposure Indicator',
    coverageIds: ['ssrf', 'info-disclosure'],
    scope: 'web2',
    kinds: ['javascript', 'html', 'json', 'yaml', 'env', 'text'],
    regex: /169\.254\.169\.254/g,
    standardRef: 'OWASP A10:2021 · CWE-918',
    description: 'Reference to the cloud instance metadata IP address detected. Verify no server-side fetcher can reach link-local or metadata endpoints.',
    remediation: 'Block 169.254.0.0/16 and RFC1918 CIDRs on all outbound fetches and enforce IMDSv2 on cloud hosts.',
  },
  {
    ruleId: 'LA-INFO-001',
    title: 'Public source map reference detected',
    severity: 'low',
    confidence: 'high',
    category: 'Information Disclosure',
    coverageIds: ['info-disclosure'],
    scope: 'shared',
    kinds: ['javascript', 'css'],
    regex: /[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g,
    standardRef: 'OWASP A05:2021 · CWE-200',
    description: 'Source maps can expose original unminified source code, internal comments, routes, and architecture details to anyone who downloads them.',
    remediation: 'Upload source maps only to private error-tracking systems and strip public .map files from production deployments.',
  },
  {
    ruleId: 'LA-INFO-002',
    title: 'Sensitive dotfile or debug path string referenced',
    severity: 'medium',
    confidence: 'medium',
    category: 'Information Disclosure',
    coverageIds: ['info-disclosure'],
    scope: 'shared',
    kinds: ['javascript', 'html', 'json', 'yaml', 'text'],
    regex: /(?:\/\.env(?:\.\w+)?|\/\.git\/(?:config|HEAD)|\/debug\/pprof|\/actuator\/env|\/phpinfo\.php)\b/gi,
    standardRef: 'OWASP A05:2021 · CWE-538',
    description: 'Reference to a sensitive configuration, repository, or debug endpoint was found. Ensure these paths are never publicly served in production.',
    remediation: 'Deny public HTTP access to dotfiles, VCS directories, and diagnostic endpoints at the web server or CDN layer.',
  },
  {
    ruleId: 'LA-GQL-001',
    title: 'GraphQL introspection query (__schema) detected',
    severity: 'medium',
    confidence: 'high',
    category: 'GraphQL Exposure',
    coverageIds: ['graphql'],
    scope: 'web2',
    kinds: ['javascript', 'json', 'text'],
    regex: /\b(__schema|__type|IntrospectionQuery)\b/g,
    standardRef: 'OWASP API8:2023 · CWE-200',
    description: 'Client assets contain GraphQL introspection terms. Verify introspection is disabled on production GraphQL servers.',
    remediation: 'Disable introspection in production GraphQL configuration and apply query depth/complexity limits.',
  },
  {
    ruleId: 'LA-LOGIC-001',
    title: 'Client-side financial / withdrawal amount calculation',
    severity: 'medium',
    confidence: 'low',
    category: 'Business Logic Review',
    coverageIds: ['business-logic', 'web3-withdrawals-custody'],
    scope: 'shared',
    kinds: ['javascript', 'json'],
    regex: /\b(withdrawalFee|discountAmount|unitPrice|negativeAmount|couponCode|feePercent)\b\s*[:=]/gi,
    standardRef: 'OWASP A04:2021 · CWE-840',
    description: 'Pricing, fee, coupon, or withdrawal math appears in client code. Always confirm the backend recalculates totals authoritatively.',
    remediation: 'Recompute prices/fees on the server, enforce positive numeric bounds, and protect balance mutations with atomic locks and idempotency keys.',
  },
  {
    ruleId: 'LA-W3-001',
    title: 'Unlimited token approval constant (MaxUint256) detected',
    severity: 'high',
    confidence: 'high',
    category: 'Web3 Approval Risk',
    coverageIds: ['web3-signing-permit2'],
    scope: 'web3',
    kinds: ['javascript', 'solidity', 'json'],
    regex: /(?:MaxUint256|MAX_UINT256|0x[fF]{64}|2\s*\*\*\s*256\s*-\s*1|type\s*\(\s*uint256\s*\)\.max)/g,
    standardRef: 'EIP-20 · Permit2 / Allowance Best Practice',
    description: 'Requesting infinite token allowances lets a compromised spender contract or phishing signature drain a user’s entire token balance.',
    remediation: 'Default to exact-amount approvals matching the current order amount and provide a clear revoke flow.',
    secureExample: 'await token.approve(spender, exactOrderAmount);',
  },
  {
    ruleId: 'LA-W3-002',
    title: 'Legacy eth_sign blind-signing RPC call detected',
    severity: 'critical',
    confidence: 'high',
    category: 'Web3 Signing Risk',
    coverageIds: ['web3-signing-permit2'],
    scope: 'web3',
    kinds: ['javascript', 'html'],
    regex: /['"]eth_sign['"]/g,
    standardRef: 'EIP-712 · Wallet Signing Safety',
    description: 'eth_sign asks wallets to sign an opaque 32-byte hash without human-readable context, enabling malicious transaction blind signing.',
    remediation: 'Replace eth_sign with eth_signTypedData_v4 (EIP-712) so wallets display structured fields and expiration clearly.',
    secureExample: 'provider.request({ method: "eth_signTypedData_v4", params: [addr, typedJson] });',
  },
  {
    ruleId: 'LA-W3-003',
    title: 'Permit2 / gasless permit signature flow detected',
    severity: 'medium',
    confidence: 'medium',
    category: 'Web3 Permit2 Review',
    coverageIds: ['web3-signing-permit2'],
    scope: 'web3',
    kinds: ['javascript', 'solidity', 'json'],
    regex: /\b(PermitSingle|PermitBatch|permitTransferFrom|0x000000000022d473030f116ddee9f6b43ac78ba3|eth_signTypedData(?:_v[34])?)\b/gi,
    standardRef: 'Permit2 · EIP-712 / EIP-2612',
    description: 'Permit2 or typed-data approval signing is present. Ensure users see exact spender address, token amount, nonce, and short expiration.',
    remediation: 'Use short deadlines, bound exact amounts, validate chainId/verifyingContract, and preview approvals before signing.',
  },
  {
    ruleId: 'LA-W3-004',
    title: 'Insecure unencrypted Web3 RPC endpoint (http:// or ws://)',
    severity: 'high',
    confidence: 'high',
    category: 'Web3 RPC Transport',
    coverageIds: ['web3-rpc'],
    scope: 'web3',
    kinds: ['javascript', 'json', 'env', 'yaml', 'text'],
    regex: /\b(?:http|ws):\/\/(?!(?:localhost|127\.0\.0\.1)\b)[^\s'"`,]*(?:rpc|infura|alchemy|quicknode|ankr|mainnet|eth|polygon|bsc|arbitrum|solana)[^\s'"`,]*/gi,
    standardRef: 'Web3 Transport Security',
    description: 'Blockchain RPC traffic over plaintext http:// or ws:// can be intercepted or tampered with to display forged balances or results.',
    remediation: 'Use HTTPS/WSS exclusively and allowlist trusted RPC endpoints.',
  },
  {
    ruleId: 'LA-W3-005',
    title: 'Solidity tx.origin authentication pattern',
    severity: 'high',
    confidence: 'high',
    category: 'Smart Contract Security',
    coverageIds: ['broken-access-control', 'web3-withdrawals-custody'],
    scope: 'web3',
    kinds: ['solidity'],
    regex: /\btx\.origin\b/g,
    standardRef: 'SWC-115 · Authorization through tx.origin',
    description: 'Using tx.origin for authorization exposes smart contracts to phishing relay attacks through intermediate contracts.',
    remediation: 'Use msg.sender for caller authorization instead of tx.origin.',
    secureExample: 'require(msg.sender == owner, "Unauthorized");',
  },
  {
    ruleId: 'LA-SEC-001',
    title: 'Potential hardcoded AWS access key ID',
    severity: 'critical',
    confidence: 'high',
    category: 'Sensitive Data Exposure',
    coverageIds: ['info-disclosure', 'web3-private-keys'],
    scope: 'shared',
    kinds: ['javascript', 'html', 'json', 'env', 'yaml', 'xml', 'text', 'css'],
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    isSecret: true,
    strongSecretFormat: true,
    standardRef: 'CWE-798 · Hardcoded Credentials',
    description: 'A string matching an AWS access key ID format was detected in client-facing or static assets.',
    remediation: 'Rotate and revoke the key immediately in IAM, remove it from frontend code/history, and switch to short-lived server roles.',
  },
  {
    ruleId: 'LA-SEC-002',
    title: 'Private key PEM header detected',
    severity: 'critical',
    confidence: 'high',
    category: 'Sensitive Data Exposure',
    coverageIds: ['info-disclosure', 'web3-private-keys'],
    scope: 'shared',
    kinds: ['javascript', 'html', 'json', 'env', 'yaml', 'text'],
    regex: /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----/g,
    isSecret: true,
    strongSecretFormat: true,
    standardRef: 'CWE-321 · Exposed Private Key',
    description: 'A PEM private key header appears in the analyzed asset. Exposing private keys compromises TLS, signing, or server authentication.',
    remediation: 'Remove the key immediately, revoke and reissue affected certificates/keys, and store private keys strictly inside a server vault.',
  },
  {
    ruleId: 'LA-SEC-003',
    title: 'Potential hardcoded blockchain private key or mnemonic assignment',
    severity: 'critical',
    confidence: 'high',
    category: 'Web3 Key Exposure',
    coverageIds: ['web3-private-keys', 'info-disclosure'],
    scope: 'web3',
    kinds: ['javascript', 'json', 'env', 'yaml', 'solidity', 'text'],
    regex: /\b(?:private[_\s-]?key|wallet[_\s-]?key|hot[_\s-]?wallet|signer[_\s-]?key|mnemonic|seed[_\s-]?phrase)\s*["']?\s*[:=]\s*["'](0x[0-9a-fA-F]{64}|[a-z]+(?:\s+[a-z]+){11,23})["']/gi,
    isSecret: true,
    strongSecretFormat: true,
    standardRef: 'CWE-798 · Web3 Custody Security',
    description: 'A hardcoded wallet private key or mnemonic seed phrase assignment was detected. Anyone with access to this file can drain associated funds.',
    remediation: 'Immediately transfer funds from the affected wallet to a freshly generated hardware/multi-sig wallet and remove keys from source control.',
  },
  {
    ruleId: 'LA-SEC-004',
    title: 'Potential hardcoded API secret / bearer token assignment',
    severity: 'high',
    confidence: 'medium',
    category: 'Sensitive Data Exposure',
    coverageIds: ['info-disclosure', 'web3-private-keys'],
    scope: 'shared',
    kinds: ['javascript', 'html', 'json', 'env', 'yaml', 'text'],
    regex: /\b(?:api[_\s-]?secret|client[_\s-]?secret|stripe[_\s-]?secret|webhook[_\s-]?secret|auth[_\s-]?token|secret[_\s-]?key|database[_\s-]?url|db[_\s-]?password)\s*["']?\s*[:=]\s*["']([^"'\s]{10,})["']/gi,
    isSecret: true,
    standardRef: 'CWE-798 · Hardcoded Credentials',
    description: 'A credential-like assignment was detected in static content. Keep sensitive API secrets and database URLs exclusively on the server.',
    remediation: 'Move secrets to server-side environment variables, proxy private API calls through backend routes, and rotate any exposed values.',
  },
  {
    ruleId: 'LA-SEC-005',
    title: 'Exposed .env configuration variable in asset',
    severity: 'high',
    confidence: 'high',
    category: 'Configuration Exposure',
    coverageIds: ['info-disclosure'],
    scope: 'shared',
    kinds: ['env', 'text'],
    regex: /^(?:AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|DATABASE_URL|POSTGRES_URL|JWT_SECRET|PRIVATE_KEY|MNEMONIC|OPENAI_API_KEY|REDIS_URL)\s*=\s*(.+)$/gm,
    isSecret: true,
    standardRef: 'OWASP A05:2021 · CWE-538',
    description: 'Sensitive environment variables should never be publicly accessible over HTTP or bundled into client builds.',
    remediation: 'Block public access to .env files, remove them from version control, and rotate all contained credentials.',
  },
  {
    ruleId: 'LA-SEC-006',
    title: 'CSS url() loads external insecure http:// resource',
    severity: 'low',
    confidence: 'high',
    category: 'Mixed Content',
    coverageIds: ['web3-frontend-hijack'],
    scope: 'shared',
    kinds: ['css', 'html'],
    regex: /url\(\s*['"]?http:\/\/(?!(?:localhost|127\.0\.0\.1)\b)[^)'"]+/gi,
    standardRef: 'OWASP A02:2021 · Mixed Content',
    description: 'Stylesheet or HTML references an unencrypted http:// asset, enabling downgrade warnings or network tampering.',
    remediation: 'Upgrade external stylesheet asset URLs to https:// or self-host them.',
  },
  {
    ruleId: 'LA-FILE-001',
    title: 'File upload input / multipart handler present',
    severity: 'info',
    confidence: 'high',
    category: 'File Upload Review',
    coverageIds: ['file-upload'],
    scope: 'web2',
    kinds: ['html', 'javascript'],
    regex: /(?:type\s*=\s*['"]file['"]|multipart\/form-data)/gi,
    standardRef: 'OWASP A04:2021 · CWE-434',
    description: 'File upload surface detected. Ensure backend validates magic bytes, enforces size caps, renames files safely, and uses non-executable storage.',
    remediation: 'Validate file contents server-side with allowlists and isolate storage outside the application web root.',
  },
  {
    ruleId: 'LA-WEB3-WS',
    title: 'WebSocket connection detected (review real-time sync & auth)',
    severity: 'info',
    confidence: 'high',
    category: 'WebSocket Security',
    coverageIds: ['web3-withdrawals-custody', 'web3-rpc'],
    scope: 'shared',
    kinds: ['javascript', 'html'],
    regex: /new\s+WebSocket\s*\(/g,
    standardRef: 'Real-Time API Security',
    description: 'Verify WebSocket channels authenticate subscriptions server-side, validate message origins, and avoid race conditions on balance/order updates.',
    remediation: 'Use wss://, verify Origin headers on handshake, authorize per-channel subscriptions, and treat server DB state as authoritative.',
  },
];

export function auditResponseHeaders(headers?: ResponseHeadersMap): HeaderAuditItem[] {
  if (!headers || Object.keys(headers).length === 0) return [];
  const lowerMap: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    lowerMap[k.toLowerCase()] = String(v);
  }
  const get = (name: string): string | null => lowerMap[name.toLowerCase()] ?? null;
  const items: HeaderAuditItem[] = [];

  const csp = get('content-security-policy');
  if (!csp) {
    items.push({
      header: 'Content-Security-Policy',
      present: false,
      value: null,
      status: 'fail',
      recommendation: 'Add a strict CSP header restricting script-src, object-src, and frame-ancestors to reduce XSS and wallet-hijacking risk.',
    });
  } else if (/unsafe-inline|unsafe-eval|\*\s*(?:;|$)/.test(csp)) {
    items.push({
      header: 'Content-Security-Policy',
      present: true,
      value: csp,
      status: 'warning',
      recommendation: 'CSP is present but allows unsafe-inline, unsafe-eval, or wildcard sources. Migrate to nonces or hashes.',
    });
  } else {
    items.push({
      header: 'Content-Security-Policy',
      present: true,
      value: csp,
      status: 'pass',
      recommendation: 'CSP header is configured without unsafe-inline or unsafe-eval wildcards.',
    });
  }

  const hsts = get('strict-transport-security');
  items.push({
    header: 'Strict-Transport-Security',
    present: Boolean(hsts),
    value: hsts,
    status: hsts ? (/max-age=\d{6,}/.test(hsts) ? 'pass' : 'warning') : 'warning',
    recommendation: hsts
      ? 'HSTS is enabled. Consider max-age=31536000; includeSubDomains when all subdomains support HTTPS.'
      : 'Enable HSTS (max-age=31536000; includeSubDomains) to prevent protocol downgrade attacks.',
  });

  const xcto = get('x-content-type-options');
  items.push({
    header: 'X-Content-Type-Options',
    present: Boolean(xcto),
    value: xcto,
    status: xcto?.toLowerCase().includes('nosniff') ? 'pass' : 'warning',
    recommendation: xcto?.toLowerCase().includes('nosniff')
      ? 'MIME sniffing protection is enabled.'
      : 'Set X-Content-Type-Options: nosniff to prevent MIME sniffing.',
  });

  const xfo = get('x-frame-options');
  const hasFrameAncestors = Boolean(csp && /frame-ancestors/i.test(csp));
  items.push({
    header: 'X-Frame-Options / frame-ancestors',
    present: Boolean(xfo || hasFrameAncestors),
    value: xfo || (hasFrameAncestors ? 'Covered by CSP frame-ancestors' : null),
    status: xfo || hasFrameAncestors ? 'pass' : 'warning',
    recommendation: xfo || hasFrameAncestors
      ? 'Clickjacking protection is configured.'
      : 'Configure CSP frame-ancestors or X-Frame-Options to prevent clickjacking overlays.',
  });

  const refPol = get('referrer-policy');
  items.push({
    header: 'Referrer-Policy',
    present: Boolean(refPol),
    value: refPol,
    status: refPol ? 'pass' : 'info',
    recommendation: refPol
      ? 'Referrer-Policy is present.'
      : 'Add Referrer-Policy: strict-origin-when-cross-origin to limit leaking paths/query params to third parties.',
  });

  const permPol = get('permissions-policy');
  items.push({
    header: 'Permissions-Policy',
    present: Boolean(permPol),
    value: permPol,
    status: permPol ? 'pass' : 'info',
    recommendation: permPol
      ? 'Permissions-Policy is configured.'
      : 'Restrict unused browser features (camera, microphone, geolocation) via Permissions-Policy.',
  });

  const acao = get('access-control-allow-origin');
  const acac = get('access-control-allow-credentials');
  if (acao) {
    const isWildcardCreds = acao.trim() === '*' && acac?.toLowerCase() === 'true';
    const isWildcard = acao.trim() === '*';
    items.push({
      header: 'Access-Control-Allow-Origin',
      present: true,
      value: `${acao}${acac ? ` (Credentials: ${acac})` : ''}`,
      status: isWildcardCreds ? 'fail' : isWildcard ? 'warning' : 'pass',
      recommendation: isWildcardCreds
        ? 'Wildcard CORS combined with Allow-Credentials: true is a severe misconfiguration. Switch to an exact allowlist.'
        : isWildcard
          ? 'Wildcard CORS allows any origin to read responses. Confirm this endpoint only exposes public data.'
          : 'CORS origin is restricted. Verify origins are checked against an exact allowlist.',
    });
  }

  const cacheCtrl = get('cache-control');
  if (cacheCtrl) {
    items.push({
      header: 'Cache-Control',
      present: true,
      value: cacheCtrl,
      status: /no-store|private/i.test(cacheCtrl) ? 'pass' : 'info',
      recommendation: /no-store|private/i.test(cacheCtrl)
        ? 'Private/non-cacheable directive prevents shared proxy caching.'
        : 'Confirm no authenticated or user-specific data is served with public cache headers.',
    });
  }

  const setCookie = get('set-cookie');
  if (setCookie) {
    const missingFlags: string[] = [];
    if (!/httponly/i.test(setCookie)) missingFlags.push('HttpOnly');
    if (!/secure/i.test(setCookie)) missingFlags.push('Secure');
    if (!/samesite/i.test(setCookie)) missingFlags.push('SameSite');
    items.push({
      header: 'Set-Cookie',
      present: true,
      value: maskSecret(setCookie.slice(0, 64)) + (missingFlags.length ? ` (Missing: ${missingFlags.join(', ')})` : ''),
      status: missingFlags.length > 0 ? 'warning' : 'pass',
      recommendation: missingFlags.length
        ? `Session cookies appear to miss: ${missingFlags.join(', ')}. Add these flags to defend against theft and CSRF.`
        : 'Cookie security attributes (HttpOnly, Secure, SameSite) are present.',
    });
  }

  const poweredBy = get('x-powered-by');
  if (poweredBy) {
    items.push({
      header: 'X-Powered-By',
      present: true,
      value: poweredBy,
      status: 'info',
      recommendation: 'Remove X-Powered-By to avoid advertising exact server framework versions.',
    });
  }

  const serverHeader = get('server');
  if (serverHeader && /\d+\.\d+/.test(serverHeader)) {
    items.push({
      header: 'Server',
      present: true,
      value: serverHeader,
      status: 'info',
      recommendation: 'Hide detailed software version numbers from the Server response header.',
    });
  }

  return items;
}

export interface AnalyzeOptions {
  targetName: string;
  targetUrl?: string;
  sourceMode: ScanReport['sourceMode'];
  assets: AnalyzedAsset[];
  responseHeaders?: ResponseHeadersMap;
  customRules?: CustomRule[];
  notes?: string;
  scanTelemetry?: ScanReport['scanTelemetry'];
}

export function analyzeAssets(options: AnalyzeOptions): ScanReport {
  const findings: Finding[] = [];
  const endpoints: EndpointEntry[] = [];
  const thirdParty: ThirdPartyResource[] = [];
  const sensitiveMatches: SensitiveMatch[] = [];
  const reconstructedRequests: ReconstructedRequest[] = [];
  const bytecodeResults: BytecodeAnalysisResult[] = [];
  let astAnalyzedFiles = 0;

  const seenFindingKey = new Set<string>();
  const seenEndpoint = new Set<string>();
  const seenThirdParty = new Set<string>();
  const seenSensitive = new Set<string>();
  const seenAstCoveredLine = new Set<string>();

  const targetHost = options.targetUrl ? extractHostname(options.targetUrl) : null;

  // 0. Parse Source Maps & HAR archives to recover additional virtual assets
  const sourceMapParsed = parseSourceMaps(options.assets);
  const harParsed = parseHarAssets(options.assets);
  reconstructedRequests.push(...harParsed.requests);

  const mergedHeaders: ResponseHeadersMap = {
    ...harParsed.responseHeaders,
    ...(options.responseHeaders ?? {}),
  };

  const allAssets: AnalyzedAsset[] = [
    ...options.assets,
    ...sourceMapParsed.recoveredAssets,
    ...harParsed.virtualAssets,
  ];

  // Redact secret-like substrings even when a non-secret rule matches on the same line
  const redactLineSecrets = (lineText: string): string => {
    let out = lineText;
    out = out.replace(/\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, (m) => maskSecret(m));
    out = out.replace(
      /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)/g,
      (m) => maskSecret(m)
    );
    out = out.replace(
      /(\b(?:api[_\s-]?secret|client[_\s-]?secret|stripe[_\s-]?secret|webhook[_\s-]?secret|auth[_\s-]?token|secret[_\s-]?key|private[_\s-]?key|wallet[_\s-]?key|signer[_\s-]?key|database[_\s-]?url|db[_\s-]?password)\s*["']?\s*[:=]\s*["'])([^"'\s]{6,})(["'])/gi,
      (_all, pre: string, val: string, post: string) => `${pre}${maskSecret(val)}${post}`
    );
    return out;
  };

  for (const asset of allAssets) {
    const content = asset.content || '';
    if (!content) continue;
    const lineIndex = buildLineIndex(content);
    const getInfo = (idx: number) => offsetToLineCol(lineIndex, content, idx);
    const chunks = splitIntoOverlappingChunks(content, 250_000, 2_000);
    asset.scannedBytes = asset.sizeBytes || content.length;

    // 1. EVM Bytecode static disassembly (.bin/.bytecode or pure hex strings)
    if (asset.kind === 'bytecode' || (asset.kind === 'text' && extractBytecodeHex(content))) {
      const bc = analyzeEvmBytecode(content, asset.name);
      if (bc.isValidHex) {
        bytecodeResults.push(bc);
        for (const op of bc.opcodes) {
          if (op.risk === 'info') continue;
          const bKey = `BC-${op.opcode}:${asset.name}`;
          if (seenFindingKey.has(bKey)) continue;
          seenFindingKey.add(bKey);
          findings.push({
            id: createId('f', findings.length, bKey),
            ruleId: `LA-BC-${op.opcode}`,
            title: `Smart contract bytecode contains ${op.opcode} (${op.hex})`,
            severity: op.risk === 'high' ? 'high' : 'medium',
            confidence: 'high',
            confidenceScore: 90,
            category: 'Smart Contract Bytecode',
            coverageIds: ['web3-withdrawals-custody', 'broken-access-control'],
            scope: 'web3',
            file: asset.name,
            line: 1,
            evidenceMasked: `${op.opcode} (${op.hex}) observed ${op.count}x in ${bc.byteLength} bytes`,
            analysisEngine: 'bytecode',
            standardRef: 'EVM Static Opcode Audit',
            description: op.note,
            remediation:
              'Confirm this opcode is intentional, strictly gated by access control/multi-sig, and matches audited Solidity source.',
            status: 'open',
          });
        }
        continue;
      }
    }

    // 2. AST-based deep JavaScript analysis (taint flows, smart postMessage origin check, Web3 call sites, request reconstruction)
    let astParsed = false;
    if (asset.kind === 'javascript') {
      const astResult = analyzeJavaScriptAst(asset);
      if (astResult.parsedSuccessfully) {
        astParsed = true;
        asset.astMode = 'full-ast';
        astAnalyzedFiles++;
        reconstructedRequests.push(...astResult.requests);

        for (const af of astResult.findings) {
          const k = `${af.ruleId}:${af.file}:${af.line}`;
          if (seenFindingKey.has(k)) continue;
          seenFindingKey.add(k);
          seenAstCoveredLine.add(`${af.file}:${af.line}:${af.category}`);
          findings.push({
            ...af,
            evidenceMasked: redactLineSecrets(af.evidenceMasked),
          });
        }
      } else {
        asset.astMode = 'chunked-regex';
      }
    } else {
      asset.astMode = 'not-applicable';
    }

    // 3. Apply static regex rules across overlapping chunks (covers 100% of 10+ MB files)
    for (const rule of STATIC_RULES) {
      if (!rule.kinds.includes(asset.kind)) continue;
      let perRuleCount = 0;
      for (const chunk of chunks) {
        if (perRuleCount >= 40) break;
        const re = new RegExp(rule.regex.source, rule.regex.flags.includes('g') ? rule.regex.flags : `${rule.regex.flags}g`);
        let match: RegExpExecArray | null;
        while ((match = re.exec(chunk.text)) !== null && perRuleCount < 40) {
          const absIndex = chunk.offset + match.index;
          const info = getInfo(absIndex);
          const dedupKey = `${rule.ruleId}:${asset.name}:${info.line}`;
          if (seenFindingKey.has(dedupKey)) continue;

        // Avoid duplicate regex alerts when AST already precisely verified the same category on that line
        if (
          astParsed &&
          (rule.ruleId === 'LA-XSS-001' || rule.ruleId === 'LA-RCE-001' || rule.ruleId === 'LA-W3-002') &&
          seenAstCoveredLine.has(`${asset.name}:${info.line}:${rule.category}`)
        ) {
          continue;
        }
        // Smart FP reduction: if AST parsed a postMessage listener on this line and verified it HAS an origin check, suppress LA-DOM-002
        if (
          astParsed &&
          rule.ruleId === 'LA-DOM-002' &&
          !findings.some((f) => f.ruleId === 'AST-PM-001' && f.file === asset.name && f.line === info.line)
        ) {
          seenFindingKey.add(dedupKey);
          findings.push({
            id: createId('f', findings.length, dedupKey),
            ruleId: rule.ruleId,
            title: rule.title,
            severity: rule.severity,
            confidence: 'low',
            confidenceScore: 20,
            category: rule.category,
            coverageIds: rule.coverageIds,
            scope: rule.scope,
            file: asset.name,
            line: info.line,
            column: info.column,
            evidenceMasked: redactLineSecrets(info.lineText),
            analysisEngine: 'ast',
            suppressed: true,
            suppressionReason: 'AST inspection confirmed the message handler checks event.origin.',
            standardRef: rule.standardRef,
            description: rule.description,
            remediation: rule.remediation,
            secureExample: rule.secureExample,
            status: 'open',
          });
          continue;
        }

        seenFindingKey.add(dedupKey);
        perRuleCount++;

        const matchedText = match[0];
        const capture = match[1] || matchedText;
        const evidenceMasked = rule.isSecret
          ? redactLineSecrets(info.lineText.replace(capture, maskSecret(capture)))
          : redactLineSecrets(info.lineText);

        let suppressed = false;
        let suppressionReason: string | undefined;
        let confidenceScore = rule.confidence === 'high' ? 86 : rule.confidence === 'medium' ? 68 : 48;
        let entropyScore: number | undefined;

        if (rule.isSecret) {
          const evalRes = evaluateSecretCandidate(
            capture,
            asset.name,
            info.lineText,
            Boolean(rule.strongSecretFormat)
          );
          suppressed = evalRes.suppressed;
          suppressionReason = evalRes.reason;
          confidenceScore = evalRes.confidenceScore;
          entropyScore = evalRes.entropy;
        } else {
          const evalRes = evaluateFindingFalsePositive(
            rule.ruleId,
            asset.name,
            info.lineText,
            rule.confidence
          );
          suppressed = evalRes.suppressed;
          suppressionReason = evalRes.reason;
          confidenceScore = evalRes.confidenceScore;
        }

        findings.push({
          id: createId('f', findings.length, dedupKey),
          ruleId: rule.ruleId,
          title: rule.title,
          severity: rule.severity,
          confidence: confidenceScore >= 80 ? 'high' : confidenceScore >= 55 ? 'medium' : 'low',
          confidenceScore,
          category: rule.category,
          coverageIds: rule.coverageIds,
          scope: rule.scope,
          file: asset.name,
          line: info.line,
          column: info.column,
          evidenceMasked,
          evidenceRaw: rule.isSecret ? info.lineText : undefined,
          hasSecretValue: Boolean(rule.isSecret),
          entropyScore,
          analysisEngine: asset.origin === 'sourcemap-recovered' ? 'sourcemap' : rule.isSecret ? 'entropy' : 'regex',
          suppressed,
          suppressionReason,
          standardRef: rule.standardRef,
          description: rule.description,
          remediation: rule.remediation,
          secureExample: rule.secureExample,
          status: 'open',
        });

        if (rule.isSecret) {
          const sKey = `${rule.ruleId}:${asset.name}:${info.line}`;
          if (!seenSensitive.has(sKey)) {
            seenSensitive.add(sKey);
            sensitiveMatches.push({
              id: createId('sec', sensitiveMatches.length, sKey),
              type: rule.title.replace(/^Potential hardcoded /, ''),
              severity: rule.severity,
              maskedValue: maskSecret(capture),
              rawValue: capture,
              entropy: entropyScore,
              confidenceScore,
              suppressed,
              suppressionReason,
              sourceFile: asset.name,
              line: info.line,
              notes: rule.description,
            });
            }
          }
        }
      }
    }

    // 4. Inspect JWT-shaped tokens locally
    const jwtRegex = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
    let jwtMatch: RegExpExecArray | null;
    while ((jwtMatch = jwtRegex.exec(content)) !== null) {
      const token = jwtMatch[0];
      const header = tryDecodeJwtHeader(token);
      if (!header) continue;
      const info = getInfo(jwtMatch.index);
      const alg = String(header.alg || 'unknown');
      const isAlgNone = alg.toLowerCase() === 'none';
      const evalRes = evaluateSecretCandidate(token, asset.name, info.lineText, true);
      const sKey = `jwt:${asset.name}:${info.line}:${alg}`;
      if (!seenSensitive.has(sKey)) {
        seenSensitive.add(sKey);
        sensitiveMatches.push({
          id: createId('sec', sensitiveMatches.length, sKey),
          type: isAlgNone ? 'JWT Token (alg: none!)' : `JWT Token (alg: ${alg})`,
          severity: isAlgNone ? 'critical' : 'medium',
          maskedValue: maskSecret(token),
          rawValue: token,
          entropy: evalRes.entropy,
          confidenceScore: evalRes.confidenceScore,
          sourceFile: asset.name,
          line: info.line,
          notes: isAlgNone
            ? 'Decoded header specifies alg: "none", indicating unsigned token acceptance risk.'
            : `Decoded JWT header uses ${alg}. Verify signature enforcement, short TTL, and storage method.`,
          jwtHeader: header,
        });
      }

      const fKey = `LA-JWT-001:${asset.name}:${info.line}`;
      if (!seenFindingKey.has(fKey)) {
        seenFindingKey.add(fKey);
        findings.push({
          id: createId('f', findings.length, fKey),
          ruleId: 'LA-JWT-001',
          title: isAlgNone
            ? 'Unsigned JWT header detected (alg: "none")'
            : `Hardcoded JWT token detected (alg: ${alg})`,
          severity: isAlgNone ? 'critical' : 'medium',
          confidence: 'high',
          confidenceScore: isAlgNone ? 98 : 84,
          category: 'JWT Security',
          coverageIds: ['jwt-flaws', 'info-disclosure'],
          scope: 'shared',
          file: asset.name,
          line: info.line,
          column: info.column,
          evidenceMasked: redactLineSecrets(info.lineText.replace(token, maskSecret(token))),
          evidenceRaw: info.lineText,
          hasSecretValue: true,
          entropyScore: evalRes.entropy,
          analysisEngine: 'entropy',
          standardRef: 'OWASP A07:2021 · CWE-347',
          description: isAlgNone
            ? 'A JWT using alg: "none" has no cryptographic signature and can be forged if accepted by the server.'
            : 'An embedded JWT token was found in static content. Tokens should not be hardcoded into bundles or repositories.',
          remediation: 'Explicitly reject alg: "none" on the server, pin expected signing algorithms, and issue short-lived tokens dynamically.',
          secureExample: 'jwt.verify(token, publicKey, { algorithms: ["RS256"] });',
          status: 'open',
        });
      }
    }

    // 5. Extract HTML external resources & SRI checks
    if (asset.kind === 'html') {
      const tagRegex = /<(script|link|iframe|img|form)\b([^>]*)>/gi;
      let tagMatch: RegExpExecArray | null;
      while ((tagMatch = tagRegex.exec(content)) !== null) {
        const tagName = tagMatch[1].toLowerCase();
        const attrs = tagMatch[2] || '';
        const info = getInfo(tagMatch.index);

        const attrVal = (name: string): string | null => {
          const r = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
          const m = r.exec(attrs);
          return m ? (m[1] ?? m[2] ?? m[3] ?? '') : null;
        };

        if (tagName === 'form') {
          const method = (attrVal('method') || 'get').toLowerCase();
          const action = attrVal('action') || '';
          if (method === 'post' && action) {
            const epKey = `form:${action}`;
            if (!seenEndpoint.has(epKey)) {
              seenEndpoint.add(epKey);
              endpoints.push({
                id: createId('ep', endpoints.length, epKey),
                value: action,
                kind: /login|auth|signin|signup|password|otp|2fa/i.test(action)
                  ? 'auth-route'
                  : 'rest-api',
                sourceFile: asset.name,
                line: info.line,
                notes: 'HTML POST form action — verify CSRF token & SameSite cookie protection.',
                reviewPriority: 'medium',
              });
            }
          }
          continue;
        }

        const rawUrl = tagName === 'link' ? attrVal('href') : attrVal('src');
        if (!rawUrl || rawUrl.startsWith('data:') || rawUrl.startsWith('#')) continue;

        const isExternal =
          /^(?:https?:)?\/\//i.test(rawUrl) &&
          (!targetHost || extractHostname(rawUrl) !== targetHost);

        if (isExternal) {
          const domain = extractHostname(rawUrl);
          if (domain) {
            const rel = (attrVal('rel') || '').toLowerCase();
            const isStylesheet = tagName === 'link' && rel.includes('stylesheet');
            const isScript = tagName === 'script';
            const integrity = attrVal('integrity');
            const crossOrigin = attrVal('crossorigin');
            const hasSri = isScript || isStylesheet ? Boolean(integrity && /sha(?:256|384|512)-/i.test(integrity)) : null;

            const tpKey = `${tagName}:${rawUrl}`;
            if (!seenThirdParty.has(tpKey)) {
              seenThirdParty.add(tpKey);
              thirdParty.push({
                id: createId('tp', thirdParty.length, tpKey),
                domain,
                url: rawUrl,
                resourceType: isScript
                  ? 'script'
                  : isStylesheet
                    ? 'stylesheet'
                    : tagName === 'iframe'
                      ? 'iframe'
                      : tagName === 'img'
                        ? 'image'
                        : 'link',
                hasSri,
                crossOrigin,
                sourceFile: asset.name,
                line: info.line,
                category: categorizeDomain(domain),
              });
            }

            if (isScript && !hasSri) {
              const sriKey = `LA-SRI-001:${asset.name}:${info.line}:${domain}`;
              if (!seenFindingKey.has(sriKey)) {
                seenFindingKey.add(sriKey);
                findings.push({
                  id: createId('f', findings.length, sriKey),
                  ruleId: 'LA-SRI-001',
                  title: `External script missing Subresource Integrity (SRI): ${domain}`,
                  severity: 'medium',
                  confidence: 'high',
                  confidenceScore: 88,
                  category: 'Supply Chain / SRI',
                  coverageIds: ['web3-frontend-hijack'],
                  scope: 'shared',
                  file: asset.name,
                  line: info.line,
                  column: info.column,
                  evidenceMasked: info.lineText,
                  analysisEngine: 'regex',
                  standardRef: 'OWASP A08:2021 · CWE-829',
                  description: 'Third-party script loaded without an integrity hash can execute altered code if the upstream CDN or package is compromised.',
                  remediation: 'Pin an immutable version URL and add integrity="sha384-..." plus crossorigin="anonymous", or self-host the script.',
                  secureExample: `<script src="${rawUrl}" integrity="sha384-..." crossorigin="anonymous"></script>`,
                  status: 'open',
                });
              }
            }
          }
        }

        if (tagName === 'iframe') {
          const sandbox = attrVal('sandbox');
          if (sandbox === null) {
            const sbKey = `LA-IFRAME-001:${asset.name}:${info.line}`;
            if (!seenFindingKey.has(sbKey)) {
              seenFindingKey.add(sbKey);
              findings.push({
                id: createId('f', findings.length, sbKey),
                ruleId: 'LA-IFRAME-001',
                title: 'Embedded iframe lacks sandbox attribute',
                severity: 'low',
                confidence: 'high',
                confidenceScore: 82,
                category: 'Client-Side Hardening',
                coverageIds: ['xss', 'dom-vulns'],
                scope: 'shared',
                file: asset.name,
                line: info.line,
                column: info.column,
                evidenceMasked: info.lineText,
                analysisEngine: 'regex',
                standardRef: 'HTML Living Standard · Defense in Depth',
                description: 'An unsandboxed iframe inherits broader navigation and scripting capabilities than necessary.',
                remediation: 'Apply a least-privilege sandbox attribute.',
                secureExample: '<iframe src="..." sandbox="allow-scripts"></iframe>',
                status: 'open',
              });
            }
          }
        }
      }
    }

    // 6. Extract API paths, GraphQL, WebSocket, RPC endpoints, and external URLs
    const urlPathPatterns: Array<{ regex: RegExp; defaultKind?: EndpointEntry['kind'] }> = [
      { regex: /\b(wss?:\/\/[^\s'"`<>),;]+)/gi, defaultKind: 'websocket' },
      {
        regex:
          /['"`](\/(?:api|v[1-4]|graphql|gql|admin|internal|auth|oauth|login|logout|register|signup|otp|2fa|reset|withdraw|deposit|kyc|orders|users|wallets|rpc|debug|actuator|swagger|openapi)[A-Za-z0-9_./:${}-]*)['"`]/gi,
      },
      { regex: /\b(https?:\/\/[^\s'"`<>),;]{6,180})/gi },
    ];

    for (const pat of urlPathPatterns) {
      pat.regex.lastIndex = 0;
      let epMatch: RegExpExecArray | null;
      let count = 0;
      while ((epMatch = pat.regex.exec(content)) !== null && count < 400) {
        const val = (epMatch[1] || '').replace(/[.,;)]+$/, '');
        if (!val || val.length < 3) continue;
        if (/w3\.org\/(?:2000\/svg|1999\/xhtml)|schema\.org/i.test(val)) continue;
        if (seenEndpoint.has(val)) continue;
        seenEndpoint.add(val);
        count++;

        const info = getInfo(epMatch.index);
        let kind: EndpointEntry['kind'] = pat.defaultKind || 'external-url';
        let reviewPriority: EndpointEntry['reviewPriority'] = 'low';
        let notes = 'Discovered reference in static asset.';

        if (/wss?:\/\//i.test(val)) {
          kind = 'websocket';
          reviewPriority = 'medium';
          notes = 'WebSocket channel — verify authentication, Origin validation, and atomic state sync.';
        } else if (/graphql|\/gql\b/i.test(val)) {
          kind = 'graphql';
          reviewPriority = 'high';
          notes = 'GraphQL endpoint — verify production introspection is disabled and resolver authz is enforced.';
        } else if (/infura|alchemy|quicknode|ankr|mainnet|testnet|\/rpc\b|ethereum|solana|polygon/i.test(val)) {
          kind = 'rpc-endpoint';
          reviewPriority = val.startsWith('http://') ? 'high' : 'medium';
          notes = 'Blockchain RPC URL — ensure TLS transport, origin restrictions, and no exposed private keys.';
        } else if (/\/(admin|internal|debug|actuator|swagger|openapi)/i.test(val)) {
          kind = 'admin-or-internal';
          reviewPriority = 'high';
          notes = 'Administrative or diagnostic path — confirm strict server-side RBAC and non-public exposure.';
        } else if (/\/(auth|oauth|login|logout|register|signup|otp|2fa|reset)/i.test(val)) {
          kind = 'auth-route';
          reviewPriority = 'high';
          notes = 'Authentication/account route — review rate limits, CSRF, session rotation, and enumeration defenses.';
        } else if (/\.env\b|\.git\b|\.bak\b|\.sql\b/i.test(val)) {
          kind = 'file-or-backup-ref';
          reviewPriority = 'high';
          notes = 'Sensitive file reference — verify it is never served publicly.';
        } else if (val.startsWith('/api') || /\/v[1-4]\//i.test(val) || /withdraw|kyc|orders|users|wallets/i.test(val)) {
          kind = 'rest-api';
          const hasIdParam = /:\w+|\$\{[^}]+\}|\/\d+(?:\/|$)|\{id\}|userId|orderId|accountId/i.test(val);
          reviewPriority = hasIdParam ? 'high' : 'medium';
          notes = hasIdParam
            ? 'Parameterized endpoint — verify server-side ownership checks to prevent IDOR.'
            : 'API endpoint reference — verify server-side authentication and authorization.';
        } else if (val.startsWith('http://') || val.startsWith('https://')) {
          const domain = extractHostname(val);
          if (domain && (!targetHost || domain !== targetHost)) {
            const tpKey = `ref:${domain}`;
            if (!seenThirdParty.has(tpKey)) {
              seenThirdParty.add(tpKey);
              thirdParty.push({
                id: createId('tp', thirdParty.length, tpKey),
                domain,
                url: val,
                resourceType: 'connect',
                hasSri: null,
                crossOrigin: null,
                sourceFile: asset.name,
                line: info.line,
                category: categorizeDomain(domain),
              });
            }
          }
        }

        endpoints.push({
          id: createId('ep', endpoints.length, val),
          value: val,
          kind,
          categoryGroup: categorizeEndpointGroup(val, kind),
          sourceFile: asset.name,
          line: info.line,
          notes,
          reviewPriority,
        });
      }
    }
  }

  // 7. Subdomain, Next.js Route, Parameter, Library & Offline Dependency Extraction
  const subdomains = extractSubdomains(allAssets, options.targetUrl);
  const nextRoutes = extractNextRoutes(allAssets);
  const interestingParams = extractInterestingParams(allAssets);
  const libraries = fingerprintJsLibraries(allAssets);
  const dependencyHints = detectDependencyConfusionHints(allAssets);

  // 7b. Library version advisories as findings (strictly offline heuristics)
  for (const lib of libraries) {
    if (lib.advisory && (lib.severity === 'high' || lib.severity === 'medium')) {
      findings.push({
        id: createId('f', findings.length, `lib:${lib.name}:${lib.version}`),
        ruleId: `LA-LIB-${lib.name.replace(/[^A-Z0-9]/gi, '').slice(0, 6).toUpperCase()}`,
        title: `Outdated library detected: ${lib.name}${lib.version ? ` ${lib.version}` : ''}`,
        severity: lib.severity,
        confidence: 'medium',
        confidenceScore: 76,
        category: 'Software Supply Chain',
        coverageIds: ['web3-cdn-supply-chain'],
        scope: 'shared',
        file: lib.sourceFile,
        line: 1,
        evidenceMasked: `${lib.name} ${lib.version || '(version inferred)'} via ${lib.detectionMethod}`,
        analysisEngine: 'regex',
        standardRef: 'OWASP A06:2021 · Vulnerable Components',
        description: lib.advisory,
        remediation: `Upgrade ${lib.name} to a current patched release and enforce lockfile integrity/SRI.`,
        status: 'open',
      });
    }
  }

  // 7c. Apply user-defined custom passive regex rules
  if (options.customRules && options.customRules.length > 0) {
    findings.push(...applyCustomRules(allAssets, options.customRules));
  }

  // 8. Audit HTTP Response Headers
  const headerAudit = auditResponseHeaders(mergedHeaders);
  for (const item of headerAudit) {
    if (item.status === 'fail' || item.status === 'warning') {
      const severity: Severity = item.status === 'fail' ? 'high' : 'medium';
      findings.push({
        id: createId('f', findings.length, `hdr:${item.header}`),
        ruleId: `LA-HDR-${item.header.replace(/[^A-Z]/gi, '').slice(0, 6).toUpperCase()}`,
        title: item.present
          ? `Weak security header configuration: ${item.header}`
          : `Missing security header: ${item.header}`,
        severity,
        confidence: 'high',
        confidenceScore: 95,
        category: 'HTTP Security Headers',
        coverageIds:
          item.header === 'Access-Control-Allow-Origin'
            ? ['cors']
            : item.header === 'Set-Cookie'
              ? ['csrf', 'auth-session-2fa']
              : item.header === 'Content-Security-Policy'
                ? ['xss', 'web3-frontend-hijack']
                : ['cache-smuggling', 'info-disclosure'],
        scope: 'shared',
        file: 'HTTP Response Headers',
        line: 1,
        evidenceMasked: item.present ? `${item.header}: ${item.value}` : `${item.header}: (not present)`,
        analysisEngine: 'header',
        standardRef: 'OWASP Secure Headers Project',
        description: item.recommendation,
        remediation: item.recommendation,
        status: 'open',
      });
    }
  }

  const severityOrder: Record<Severity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };
  findings.sort((a, b) => {
    if (Boolean(a.suppressed) !== Boolean(b.suppressed)) {
      return a.suppressed ? 1 : -1;
    }
    return severityOrder[a.severity] - severityOrder[b.severity];
  });

  const activeFindings = findings.filter((f) => !f.suppressed);
  const suppressedCount = findings.length - activeFindings.length;
  const uniqueDomains = new Set(thirdParty.map((t) => t.domain));

  const summary: ScanSummary = {
    totalFindings: activeFindings.length,
    suppressedCount,
    critical: activeFindings.filter((f) => f.severity === 'critical').length,
    high: activeFindings.filter((f) => f.severity === 'high').length,
    medium: activeFindings.filter((f) => f.severity === 'medium').length,
    low: activeFindings.filter((f) => f.severity === 'low').length,
    info: activeFindings.filter((f) => f.severity === 'info').length,
    filesAnalyzed: allAssets.length,
    totalBytes: allAssets.reduce((acc, a) => acc + a.sizeBytes, 0),
    endpointsFound: endpoints.length,
    subdomainsFound: subdomains.length,
    nextRoutesFound: nextRoutes.length,
    sourceMapsFound: sourceMapParsed.summaries.length,
    reconstructedRequests: reconstructedRequests.length,
    bytecodeArtifacts: bytecodeResults.length,
    thirdPartyDomains: uniqueDomains.size,
    sensitiveMatches: sensitiveMatches.filter((s) => !s.suppressed).length,
    headerWarnings: headerAudit.filter((h) => h.status === 'fail' || h.status === 'warning').length,
    astAnalyzedFiles,
    interestingParamsFound: interestingParams.length,
    librariesFound: libraries.length,
    dependencyHintsFound: dependencyHints.length,
  };

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    targetName: options.targetName,
    targetUrl: options.targetUrl,
    sourceMode: options.sourceMode,
    scannedAt: new Date().toISOString(),
    assets: allAssets,
    findings,
    endpoints,
    subdomains,
    nextRoutes,
    sourceMaps: sourceMapParsed.summaries,
    reconstructedRequests,
    bytecodeResults,
    interestingParams,
    libraries,
    dependencyHints,
    thirdParty,
    sensitiveMatches,
    headerAudit,
    summary,
    checklistState: {},
    notes: options.notes,
    scanTelemetry: options.scanTelemetry,
  };
}
