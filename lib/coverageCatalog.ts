import type { CoverageCategory } from './types';

export const COVERAGE_CATALOG: CoverageCategory[] = [
  // Access & Authorization
  {
    id: 'idor',
    title: 'IDOR (Insecure Direct Object Reference)',
    group: 'Access & Authorization',
    scope: 'shared',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Flags parameterized API paths (e.g., /orders/:id, /kyc/:userId, ?account_id=) in client bundles for manual authorization verification.',
    owaspOrStandard: 'OWASP API1:2023 · CWE-639',
    checklist: [
      'Verify every resource lookup enforces server-side ownership against the authenticated session user ID.',
      'Replace sequential integer IDs with unguessable UUIDv4/ULID identifiers where appropriate (defense in depth, not a replacement for authz).',
      'Audit KYC document, trade history, order, invoice, and withdrawal endpoints with cross-account test users in staging.',
    ],
    remediationSummary:
      'Always derive the actor identity from the verified server session or token, and filter database queries by both resourceId and ownerId.',
  },
  {
    id: 'broken-access-control',
    title: 'Broken Access Control & Privilege Escalation',
    group: 'Access & Authorization',
    scope: 'shared',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Surfaces references to /admin, /internal, role-gating flags, and client-side authorization checks that must be enforced server-side.',
    owaspOrStandard: 'OWASP A01:2021 · CWE-862',
    checklist: [
      'Verify every admin, moderation, and internal endpoint enforces role checks on the server middleware before running business logic.',
      'Confirm client-side route guards and hidden buttons never act as the sole access barrier.',
      'Test both horizontal (user A to user B) and vertical (standard user to admin) boundaries in authorized staging reviews.',
    ],
    remediationSummary:
      'Adopt deny-by-default server-side RBAC/ABAC middleware and centralize permission checks on every API handler.',
  },
  {
    id: 'mass-assignment',
    title: 'Mass Assignment',
    group: 'Access & Authorization',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Detects client payloads containing privileged field names (role, isAdmin, permissions, verified, balance) that warrant strict server allowlisting.',
    owaspOrStandard: 'OWASP API3:2023 · CWE-915',
    checklist: [
      'Verify API controllers bind request bodies to explicit DTO/schema allowlists (e.g., Zod/Pydantic strict mode).',
      'Confirm privileged attributes (role, tier, kycStatus, balance, ownerId) can never be overwritten from client update payloads.',
      'Review ORM create/update calls to ensure raw req.body objects are never spread directly into database writes.',
    ],
    remediationSummary:
      'Use explicit schema allowlists on all write endpoints and assign privileged columns strictly from server-derived state.',
  },

  // Injection & Input Handling
  {
    id: 'sqli-nosqli',
    title: 'SQL Injection & NoSQL Injection',
    group: 'Injection & Input Handling',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Scans source snippets for dynamic SQL string interpolation and unvalidated MongoDB operator patterns ($where, $gt, $ne, $regex).',
    owaspOrStandard: 'OWASP A03:2021 · CWE-89 / CWE-943',
    checklist: [
      'Verify all SQL queries use parameterized statements or ORM bindings with zero string concatenation.',
      'Validate incoming JSON query objects strictly to primitive strings/numbers so NoSQL operators cannot be injected.',
      'Use least-privilege database service accounts without schema-altering permissions.',
    ],
    remediationSummary:
      'Use parameterized prepared statements for SQL and strict scalar type validation for NoSQL queries.',
  },
  {
    id: 'cmd-rce',
    title: 'Command Injection & Remote Code Execution',
    group: 'Injection & Input Handling',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Flags dynamic code evaluation sinks (eval, new Function, string timers) and server code patterns invoking shell execution APIs.',
    owaspOrStandard: 'OWASP A03:2021 · CWE-78 / CWE-94',
    checklist: [
      'Eliminate eval(), new Function(), and dynamic require/import on untrusted inputs.',
      'Avoid shell-invoking helpers (exec, shell: true); pass explicit argument arrays with strict allowlists.',
      'Isolate any document processing or code execution inside sandboxed containers without credentials.',
    ],
    remediationSummary:
      'Replace dynamic execution with safe structured parsers, strict allowlists, and argument-array subprocess APIs.',
  },
  {
    id: 'ssti-xxe-csv',
    title: 'SSTI, XXE & CSV/HTML Injection',
    group: 'Injection & Input Handling',
    scope: 'web2',
    detectionMethod: 'manual-review',
    detectionSummary:
      'Static scan detects client-side template compilation and CSV export helpers; server-side template/XML parsers require code review.',
    owaspOrStandard: 'CWE-1336 / CWE-611 / CWE-1236',
    checklist: [
      'Verify server templates (Jinja2, Twig, Velocity, Handlebars) never render untrusted user strings directly as template source.',
      'Disable external entity resolution (DTD/XXE) in all XML parsers and reject unexpected XML content types.',
      'Sanitize or neutralize formula-leading characters (=, +, -, @) in exported CSV cells intended for spreadsheets.',
    ],
    remediationSummary:
      'Separate template code from untrusted data, harden XML parser defaults, and escape spreadsheet formula prefixes during export.',
  },
  {
    id: 'file-upload',
    title: 'File Upload Bypass',
    group: 'Injection & Input Handling',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Detects file upload inputs and multipart handlers so MIME, extension, size, and storage isolation controls can be reviewed.',
    owaspOrStandard: 'OWASP A04:2021 · CWE-434',
    checklist: [
      'Validate file type on the server using magic bytes and strict extension allowlists (not Content-Type alone).',
      'Rename uploaded files to random server-generated UUIDs and store them outside the executable web root (e.g., private object storage).',
      'Serve user-uploaded HTML/SVG files with Content-Disposition: attachment and X-Content-Type-Options: nosniff or from a separate sandbox domain.',
    ],
    remediationSummary:
      'Store uploads in non-executable object storage under randomized names and enforce magic-byte verification.',
  },

  // Client-Side & DOM
  {
    id: 'xss',
    title: 'Cross-Site Scripting (Stored, Reflected, DOM)',
    group: 'Client-Side & DOM',
    scope: 'shared',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Identifies unsafe DOM sinks (innerHTML, outerHTML, document.write, dangerouslySetInnerHTML, v-html, jQuery html()) and missing CSP protections.',
    owaspOrStandard: 'OWASP A03:2021 · CWE-79',
    checklist: [
      'Replace raw HTML sinks with framework text bindings (textContent, React JSX text) whenever rich markup is unnecessary.',
      'When rendering sanitized HTML is required, pass content through DOMPurify with a strict tag/attribute allowlist.',
      'Enforce a strict Content-Security-Policy (script-src with nonces/hashes, avoiding unsafe-inline and unsafe-eval).',
    ],
    remediationSummary:
      'Prefer context-aware text encoding by default, sanitize necessary HTML with DOMPurify, and deploy a nonce-based CSP.',
  },
  {
    id: 'dom-vulns',
    title: 'postMessage, DOM Clobbering & Prototype Pollution',
    group: 'Client-Side & DOM',
    scope: 'shared',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Flags window.addEventListener("message") without origin verification, wildcard postMessage("*"), and unsafe __proto__/merge patterns.',
    owaspOrStandard: 'CWE-345 / CWE-1321',
    checklist: [
      'Validate event.origin against an exact allowlist inside every message listener before processing event.data.',
      'Specify an explicit targetOrigin instead of "*" when calling postMessage with sensitive context.',
      'Block __proto__, constructor, and prototype keys during deep object merges or use Map/Object.create(null).',
    ],
    remediationSummary:
      'Verify exact origins on postMessage handlers, specify strict target origins, and defend recursive merge helpers against prototype keys.',
  },
  {
    id: 'csrf',
    title: 'Cross-Site Request Forgery (CSRF)',
    group: 'Client-Side & DOM',
    scope: 'web2',
    detectionMethod: 'passive-header-dom',
    detectionSummary:
      'Checks HTML forms and Set-Cookie headers for SameSite attributes and anti-CSRF token presence on state-changing workflows.',
    owaspOrStandard: 'OWASP A01:2021 · CWE-352',
    checklist: [
      'Set SameSite=Lax or Strict (or SameSite=None with strict Origin + anti-CSRF token checks if cross-site embedded) on session cookies.',
      'Require unpredictable CSRF tokens or custom headers on state-changing POST/PUT/PATCH/DELETE requests.',
      'Re-verify current password or 2FA before email change, password reset, or payout destination updates.',
    ],
    remediationSummary:
      'Pair SameSite cookie attributes with server-validated CSRF tokens and strict Origin header verification.',
  },
  {
    id: 'open-redirect',
    title: 'Open Redirect',
    group: 'Client-Side & DOM',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Identifies redirect parameter reads (redirect, next, returnUrl, callback) assigned directly to window.location or href sinks.',
    owaspOrStandard: 'OWASP A01:2021 · CWE-601',
    checklist: [
      'Allowlist relative paths starting with a single "/" (rejecting "//evil.example" protocol-relative URLs).',
      'Validate absolute redirect targets against an explicit allowlist of trusted origins.',
      'Avoid passing raw OAuth callback URLs without exact match validation on the authorization server.',
    ],
    remediationSummary:
      'Restrict redirects to verified relative paths or an explicit allowlist of trusted hostnames.',
  },

  // Transport, Headers & Auth
  {
    id: 'info-disclosure',
    title: 'Information Disclosure & Exposed Files',
    group: 'Transport, Headers & Auth',
    scope: 'shared',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Detects secret/key patterns, sourceMappingURL references, debug/config path strings (.env, .git, swagger), verbose stack traces, and server version headers.',
    owaspOrStandard: 'OWASP A05:2021 · CWE-200 / CWE-798',
    checklist: [
      'Remove hardcoded API keys, tokens, and private keys from frontend bundles and rotate any exposed credentials immediately.',
      'Disable public serving of dotfiles (.env, .git), backups, debug endpoints, and production source maps.',
      'Suppress stack traces and version banners (Server, X-Powered-By) in production error responses.',
    ],
    remediationSummary:
      'Store secrets exclusively in server environment vaults, block public access to internal artifacts, and return generic production error bodies.',
  },
  {
    id: 'cors',
    title: 'CORS Misconfiguration',
    group: 'Transport, Headers & Auth',
    scope: 'shared',
    detectionMethod: 'passive-header-dom',
    detectionSummary:
      'Audits Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers for overly permissive wildcards or reflected origins.',
    owaspOrStandard: 'OWASP A05:2021 · CWE-942',
    checklist: [
      'Never pair Access-Control-Allow-Credentials: true with wildcard or unvalidated reflected Origin headers.',
      'Match incoming Origin strictly against an exact allowlist (avoid startsWith/endsWith regex bugs).',
      'Add Vary: Origin when dynamically selecting an allowed origin.',
    ],
    remediationSummary:
      'Enforce an exact-match origin allowlist on authenticated API endpoints and avoid reflecting arbitrary origins.',
  },
  {
    id: 'ssrf',
    title: 'Server-Side Request Forgery (SSRF)',
    group: 'Transport, Headers & Auth',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Flags metadata endpoint references (169.254.169.254), loopback URLs, and URL-fetch parameters warranting backend egress validation.',
    owaspOrStandard: 'OWASP A10:2021 · CWE-918',
    checklist: [
      'Validate outbound user-supplied URLs on scheme (http/https), DNS resolution, and block private/loopback/link-local IP ranges.',
      'Disable HTTP redirects or re-validate every redirect hop against the IP blocklist.',
      'Enforce IMDSv2 (token-required) on cloud instances and isolate outbound fetchers with egress firewall rules.',
    ],
    remediationSummary:
      'Resolve hostnames and block internal/metadata CIDRs before every server-side outbound request, including redirect hops.',
  },
  {
    id: 'subdomain-takeover',
    title: 'Subdomain Takeover & Dangling DNS',
    group: 'Transport, Headers & Auth',
    scope: 'shared',
    detectionMethod: 'manual-review',
    detectionSummary:
      'Extracts third-party subdomains and cloud hosting references (S3, Azure, Heroku, GitHub Pages, Vercel) to review against DNS records.',
    owaspOrStandard: 'CWE-284 · Infrastructure Review',
    checklist: [
      'Audit DNS CNAME/ALIAS records quarterly and remove entries pointing to decommissioned cloud resources.',
      'Claim or delete unused storage buckets, app services, and marketplace custom domains immediately on retirement.',
      'Monitor Certificate Transparency logs for unauthorized certificates issued to organization subdomains.',
    ],
    remediationSummary:
      'Maintain an automated DNS asset inventory and retire CNAME records before deleting backing cloud services.',
  },
  {
    id: 'jwt-flaws',
    title: 'JWT Configuration Flaws',
    group: 'Transport, Headers & Auth',
    scope: 'shared',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Inspects JWT-shaped tokens found in bundles/headers to decode headers locally and flag alg: "none", weak HS256 secret hints, and localStorage storage.',
    owaspOrStandard: 'OWASP A07:2021 · CWE-347',
    checklist: [
      'Explicitly pin the expected signing algorithm on the server (reject alg: "none" and prevent RS256-to-HS256 confusion).',
      'Use high-entropy signing keys (256-bit+) stored in a secret manager or KMS.',
      'Keep access token lifetimes short and prefer HttpOnly, Secure cookies over localStorage for browser sessions.',
    ],
    remediationSummary:
      'Pin allowed verification algorithms explicitly, rotate strong signing keys, and avoid persisting sensitive session JWTs in localStorage.',
  },
  {
    id: 'auth-session-2fa',
    title: 'Auth Bypass, Session Fixation & 2FA/ATO Chains',
    group: 'Transport, Headers & Auth',
    scope: 'shared',
    detectionMethod: 'passive-header-dom',
    detectionSummary:
      'Audits cookie security flags (HttpOnly, Secure, SameSite), token persistence in web storage, and auth route references.',
    owaspOrStandard: 'OWASP A07:2021 · CWE-384 / CWE-287',
    checklist: [
      'Regenerate session identifiers immediately after login, privilege changes, and password resets.',
      'Require server-side verification of 2FA/MFA tokens for sensitive actions (email change, API key creation, withdrawals).',
      'Avoid trusting client-supplied boolean flags (e.g., isVerified, otpPassed) in responses or follow-up requests.',
    ],
    remediationSummary:
      'Enforce server-issued short-lived sessions with Secure/HttpOnly cookies, session rotation on auth transitions, and step-up MFA checks.',
  },
  {
    id: 'rate-limiting',
    title: 'Missing Rate Limiting & Enumeration',
    group: 'Transport, Headers & Auth',
    scope: 'shared',
    detectionMethod: 'manual-review',
    detectionSummary:
      'Inventories login, OTP, registration, password reset, and API routes that require server-side rate-limit verification.',
    owaspOrStandard: 'OWASP API4:2023 · CWE-307',
    checklist: [
      'Enforce per-IP and per-account sliding-window throttling on login, OTP verification, signup, and password reset routes.',
      'Return generic responses on account lookup/reset flows to prevent user enumeration.',
      'Apply exponential backoff or progressive challenges after repeated failed authentication attempts.',
    ],
    remediationSummary:
      'Enforce distributed rate limits at the API gateway and application layers for auth, OTP, and expensive endpoints.',
  },

  // Business Logic & APIs
  {
    id: 'business-logic',
    title: 'Business Logic, Pricing & Race Conditions',
    group: 'Business Logic & APIs',
    scope: 'shared',
    detectionMethod: 'manual-review',
    detectionSummary:
      'Flags client-side price/fee/discount/quantity/amount references so server-side recalculation and atomic locking can be audited.',
    owaspOrStandard: 'OWASP A04:2021 · CWE-362 / CWE-840',
    checklist: [
      'Recalculate totals, fees, discounts, and currency conversions strictly on the server from authoritative catalog/database records.',
      'Reject negative, zero, NaN, or overflow values for amounts and quantities at both API schema and database constraint levels.',
      'Use database transactions with SELECT ... FOR UPDATE or idempotency keys to prevent double-spend/coupon race conditions.',
    ],
    remediationSummary:
      'Perform all financial math server-side, validate positive bounds strictly, and protect balance mutations with atomic transactions and idempotency keys.',
  },
  {
    id: 'graphql',
    title: 'GraphQL Security & Introspection',
    group: 'Business Logic & APIs',
    scope: 'web2',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Detects GraphQL endpoint paths, __schema introspection queries, and batching/alias patterns in client scripts.',
    owaspOrStandard: 'OWASP API8:2023 · CWE-200',
    checklist: [
      'Disable GraphQL introspection (__schema, __type) in production environments.',
      'Enforce query depth, complexity, and alias/batching limits to prevent resource exhaustion.',
      'Apply field-level authorization checks inside resolvers rather than relying on gateway-only auth.',
    ],
    remediationSummary:
      'Disable production introspection, limit query cost/batching, and authorize every field and object inside resolver logic.',
  },
  {
    id: 'cache-smuggling',
    title: 'Web Cache Poisoning, CRLF & Request Smuggling',
    group: 'Business Logic & APIs',
    scope: 'web2',
    detectionMethod: 'passive-header-dom',
    detectionSummary:
      'Inspects Cache-Control/Vary/Pragma response headers for sensitive caching risks; HTTP desync requires proxy/edge config review.',
    owaspOrStandard: 'OWASP A05:2021 · CWE-444 / CWE-524',
    checklist: [
      'Send Cache-Control: no-store on personalized, authenticated, and sensitive API responses.',
      'Ensure unkeyed headers (X-Forwarded-Host, X-Original-URL) are never reflected into cached HTML or redirects.',
      'Normalize HTTP/1.1 vs HTTP/2 framing strictly at the reverse proxy and reject ambiguous Transfer-Encoding/Content-Length headers.',
    ],
    remediationSummary:
      'Mark personalized responses non-cacheable, strictly key cache variations, and maintain consistent HTTP parsing across proxies.',
  },

  // Web3 & Wallet Security
  {
    id: 'web3-private-keys',
    title: 'API Key & Private Key / Mnemonic Exposure',
    group: 'Web3 & Wallet Security',
    scope: 'web3',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Scans JS/JSON/Solidity/.env assets for hardcoded hex private keys, wallet secret labels, RPC provider keys, and mnemonic phrase patterns.',
    owaspOrStandard: 'OWASP SC06 · CWE-798',
    checklist: [
      'Never bundle deployer/hot-wallet private keys, seed phrases, or write-scoped API keys into frontend code or git history.',
      'Restrict public RPC/indexer keys by HTTP referrer domain and rate quota on the provider dashboard.',
      'Use hardware security modules (HSM) or multi-sig threshold custody (e.g., Safe) for treasury and hot-wallet operations.',
    ],
    remediationSummary:
      'Move signing operations strictly to isolated backend KMS/HSM or client wallet providers; restrict browser RPC keys by origin.',
  },
  {
    id: 'web3-signing-permit2',
    title: 'Blind Signing, Unlimited Approvals & Permit2 Abuse',
    group: 'Web3 & Wallet Security',
    scope: 'web3',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Detects MaxUint256 / unlimited ERC-20 approve() constants, legacy eth_sign requests, and Permit2/signature patterns lacking clear UX warnings.',
    owaspOrStandard: 'EIP-712 · Wallet UX Best Practices',
    checklist: [
      'Replace legacy eth_sign blind signing with structured EIP-712 typed data (eth_signTypedData_v4) showing domain, spender, amount, and deadline.',
      'Request exact token allowance amounts needed for the transaction rather than MaxUint256 infinite approvals by default.',
      'Show clear spender contract verification, expiration timestamps, and simulation previews before prompting Permit2 signatures.',
    ],
    remediationSummary:
      'Adopt EIP-712 human-readable signing, default to exact-amount allowances, and surface clear spender/expiration previews.',
  },
  {
    id: 'web3-frontend-hijack',
    title: 'Frontend Hijacking, CDN Compromise & Missing SRI',
    group: 'Web3 & Wallet Security',
    scope: 'web3',
    detectionMethod: 'passive-header-dom',
    detectionSummary:
      'Audits external <script> and <link> tags for missing Subresource Integrity (integrity="sha384-...") and flags suspicious wallet/drainer patterns.',
    owaspOrStandard: 'OWASP A08:2021 · CWE-829',
    checklist: [
      'Pin exact dependency versions and attach Subresource Integrity (SRI) hashes plus crossorigin="anonymous" on all third-party scripts.',
      'Enforce strict CSP script-src allowlists to reduce XSS-to-wallet-hijacking blast radius.',
      'Verify build provenance, enable branch protection, and monitor frontend hashes/ENS content records for unauthorized changes.',
    ],
    remediationSummary:
      'Self-host critical scripts or protect CDN assets with SRI hashes, strict CSP policies, and locked CI/CD supply chains.',
  },
  {
    id: 'web3-rpc',
    title: 'RPC Endpoint Manipulation & Transport',
    group: 'Web3 & Wallet Security',
    scope: 'web3',
    detectionMethod: 'automated-static',
    detectionSummary:
      'Extracts blockchain RPC URLs, flags insecure http:// or ws:// RPC endpoints, and notes unverified custom RPC overrides from query parameters.',
    owaspOrStandard: 'Web3 Client Security',
    checklist: [
      'Use HTTPS/WSS exclusively for JSON-RPC connections and never accept arbitrary RPC endpoints from URL query strings.',
      'Cross-verify critical balance/transaction state across redundant providers or finalized block confirmations server-side.',
      'Keep private node URLs and paid provider keys behind a rate-limited backend proxy when possible.',
    ],
    remediationSummary:
      'Enforce TLS-encrypted allowlisted RPC providers and validate on-chain state server-side before crediting accounts.',
  },
  {
    id: 'web3-withdrawals-custody',
    title: 'Withdrawal Logic, Hot/Cold Segregation & KYC Bypass',
    group: 'Web3 & Wallet Security',
    scope: 'web3',
    detectionMethod: 'manual-review',
    detectionSummary:
      'Identifies withdrawal, fee, balance, KYC, and WebSocket notification routes requiring backend authorization and concurrency audits.',
    owaspOrStandard: 'Exchange & Custody Security',
    checklist: [
      'Enforce strict network/role separation between cold treasury storage, automated hot wallets, and public web APIs.',
      'Serialize withdrawal mutations with database row locks, idempotency keys, and mandatory step-up 2FA + address whitelisting.',
      'Validate KYC completion state strictly on the server inside withdrawal/trading middleware (never from client flags or IDORable doc IDs).',
    ],
    remediationSummary:
      'Segregate custody tiers with multi-sig approval policies, atomic ledger accounting, mandatory withdrawal 2FA, and server-side KYC enforcement.',
  },
];
