export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ArchitectureScope = 'web2' | 'web3' | 'shared';

export type TriageStatus = 'open' | 'reviewed' | 'accepted';

export type AssetKind =
  | 'html'
  | 'javascript'
  | 'css'
  | 'json'
  | 'sourcemap'
  | 'solidity'
  | 'bytecode'
  | 'env'
  | 'xml'
  | 'yaml'
  | 'har'
  | 'text'
  | 'headers';

export interface AnalyzedAsset {
  id: string;
  name: string;
  url?: string;
  kind: AssetKind;
  sizeBytes: number;
  content: string;
  origin?: 'first-party' | 'third-party' | 'uploaded' | 'pasted' | 'sourcemap-recovered';
  contentType?: string;
  depth?: number;
  discoveredFrom?: string;
  truncated?: boolean;
  scannedBytes?: number;
  astMode?: 'full-ast' | 'chunked-regex' | 'not-applicable';
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: 'high' | 'medium' | 'low';
  confidenceScore?: number;
  category: string;
  coverageIds: string[];
  scope: ArchitectureScope;
  file: string;
  line: number;
  column?: number;
  evidenceMasked: string;
  evidenceRaw?: string;
  hasSecretValue?: boolean;
  entropyScore?: number;
  analysisEngine?: 'ast' | 'regex' | 'header' | 'entropy' | 'bytecode' | 'sourcemap' | 'har';
  taintFlow?: string;
  suppressed?: boolean;
  suppressionReason?: string;
  standardRef: string;
  description: string;
  remediation: string;
  secureExample?: string;
  status: TriageStatus;
}

export type EndpointCategoryGroup =
  | 'app-endpoint'
  | 'auth-admin'
  | 'analytics-tracking'
  | 'media-embed'
  | 'third-party-api';

export interface EndpointEntry {
  id: string;
  value: string;
  kind:
    | 'rest-api'
    | 'graphql'
    | 'websocket'
    | 'rpc-endpoint'
    | 'auth-route'
    | 'admin-or-internal'
    | 'file-or-backup-ref'
    | 'external-url';
  categoryGroup?: EndpointCategoryGroup;
  sourceFile: string;
  line: number;
  notes: string;
  reviewPriority: 'high' | 'medium' | 'low';
}

export interface SubdomainEntry {
  id: string;
  hostname: string;
  apexDomain: string;
  environment: 'production' | 'api' | 'staging-or-dev' | 'admin-or-internal' | 'web3-rpc' | 'cdn-or-static' | 'general';
  cloudProviderHint: string | null;
  sourceFile: string;
  line: number;
}

export interface NextRouteEntry {
  id: string;
  route: string;
  routerType: 'app-router' | 'pages-router' | 'api-route' | 'manifest' | 'server-action';
  sourceFile: string;
  notes: string;
}

export interface SourceMapEntry {
  id: string;
  file: string;
  mapRef: string;
  status: 'parsed' | 'referenced-only' | 'invalid';
  sourcesCount: number;
  hasEmbeddedContent: boolean;
  sampleSources: string[];
  notes: string;
}

export interface ReconstructedRequest {
  id: string;
  method: string;
  url: string;
  source: 'ast-fetch' | 'ast-axios' | 'ast-xhr' | 'har';
  sourceFile: string;
  line: number;
  headers: Record<string, string>;
  bodyKeys: string[];
  curlTemplate: string;
  authDetected: boolean;
  notes: string;
}

export interface BytecodeOpcodeHit {
  opcode: string;
  hex: string;
  count: number;
  risk: 'high' | 'medium' | 'info';
  note: string;
}

export interface BytecodeSelectorHit {
  selector: string;
  signature: string;
  category: string;
  note: string;
}

export interface BytecodeAnalysisResult {
  id: string;
  sourceFile: string;
  byteLength: number;
  isValidHex: boolean;
  hasSolidityMetadata: boolean;
  proxyPattern: 'none' | 'eip-1167-minimal' | 'eip-1967-slot';
  opcodes: BytecodeOpcodeHit[];
  selectors: BytecodeSelectorHit[];
  summaryNotes: string[];
}

export interface ThirdPartyResource {
  id: string;
  domain: string;
  url: string;
  resourceType: 'script' | 'stylesheet' | 'iframe' | 'connect' | 'image' | 'link' | 'font' | 'other';
  hasSri: boolean | null;
  crossOrigin: string | null;
  sourceFile: string;
  line: number;
  category: 'cdn' | 'analytics' | 'wallet-provider' | 'payment' | 'api-service' | 'fonts' | 'other';
}

export interface SensitiveMatch {
  id: string;
  type: string;
  severity: Severity;
  maskedValue: string;
  rawValue?: string;
  entropy?: number;
  confidenceScore?: number;
  suppressed?: boolean;
  suppressionReason?: string;
  sourceFile: string;
  line: number;
  notes: string;
  jwtHeader?: Record<string, unknown>;
}

export interface HeaderAuditItem {
  header: string;
  present: boolean;
  value: string | null;
  status: 'pass' | 'warning' | 'fail' | 'info';
  recommendation: string;
}

export interface CoverageCategory {
  id: string;
  title: string;
  group:
    | 'Access & Authorization'
    | 'Injection & Input Handling'
    | 'Client-Side & DOM'
    | 'Transport, Headers & Auth'
    | 'Business Logic & APIs'
    | 'Web3 & Wallet Security';
  scope: ArchitectureScope;
  detectionMethod: 'automated-static' | 'passive-header-dom' | 'manual-review';
  detectionSummary: string;
  owaspOrStandard: string;
  checklist: string[];
  remediationSummary: string;
}

export interface EndpointCheckResult {
  url: string;
  method: 'GET' | 'OPTIONS';
  status: number;
  statusText: string;
  elapsedMs: number;
  contentType: string;
  allowHeader: string | null;
  corsOrigin: string | null;
  corsCredentials: string | null;
  cacheControl: string | null;
  headerAudit: HeaderAuditItem[];
  notes: string[];
  checkedAt: string;
}

export interface InterestingParam {
  id: string;
  name: string;
  category:
    | 'SSRF / Open Redirect'
    | 'IDOR / Access Control'
    | 'Injection / Query'
    | 'Debug / Feature Flag'
    | 'Business Logic / Billing'
    | 'Web3 / Signing';
  risk: 'high' | 'medium' | 'low';
  source: 'url-query' | 'search-params' | 'code-key' | 'endpoint-template';
  sourceFile: string;
  line: number;
  sampleContext: string;
  note: string;
}

export interface DetectedLibrary {
  id: string;
  name: string;
  version: string | null;
  category: 'framework' | 'utility' | 'http' | 'sanitizer' | 'template' | 'web3' | 'ui' | 'crypto';
  sourceFile: string;
  detectionMethod: 'cdn-url' | 'banner' | 'package-json' | 'bundle-marker';
  advisory: string | null;
  severity: 'high' | 'medium' | 'info';
}

export interface DependencyHint {
  id: string;
  packageName: string;
  sourceFile: string;
  reason: string;
  recommendation: string;
}

export interface CustomRule {
  id: string;
  name: string;
  pattern: string;
  flags?: string;
  severity: Severity;
  category: string;
  isSecret?: boolean;
  enabled: boolean;
  description?: string;
  remediation?: string;
}

export interface ScanDiffResult {
  baselineId: string;
  currentId: string;
  newFindings: Finding[];
  resolvedFindings: Finding[];
  unchangedCount: number;
  addedEndpoints: string[];
  removedEndpoints: string[];
  addedSubdomains: string[];
  removedSubdomains: string[];
  addedThirdParty: string[];
  removedThirdParty: string[];
  libraryChanges: Array<{
    name: string;
    before: string | null;
    after: string | null;
    change: 'added' | 'removed' | 'updated';
  }>;
}

export interface ScanSummary {
  totalFindings: number;
  suppressedCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  filesAnalyzed: number;
  totalBytes: number;
  endpointsFound: number;
  subdomainsFound: number;
  nextRoutesFound: number;
  sourceMapsFound: number;
  reconstructedRequests: number;
  bytecodeArtifacts: number;
  thirdPartyDomains: number;
  sensitiveMatches: number;
  headerWarnings: number;
  astAnalyzedFiles: number;
  interestingParamsFound?: number;
  librariesFound?: number;
  dependencyHintsFound?: number;
}

export interface ScanReport {
  id: string;
  targetName: string;
  targetUrl?: string;
  sourceMode: 'live-url' | 'upload' | 'paste' | 'sample' | 'extension-import';
  scannedAt: string;
  assets: AnalyzedAsset[];
  findings: Finding[];
  endpoints: EndpointEntry[];
  subdomains: SubdomainEntry[];
  nextRoutes: NextRouteEntry[];
  sourceMaps: SourceMapEntry[];
  reconstructedRequests: ReconstructedRequest[];
  bytecodeResults: BytecodeAnalysisResult[];
  interestingParams?: InterestingParam[];
  libraries?: DetectedLibrary[];
  dependencyHints?: DependencyHint[];
  thirdParty: ThirdPartyResource[];
  sensitiveMatches: SensitiveMatch[];
  headerAudit: HeaderAuditItem[];
  summary: ScanSummary;
  checklistState: Record<string, boolean>;
  notes?: string;
  scanTelemetry?: {
    bytesFetched: number;
    urlsDiscovered: number;
    urlsFetched: number;
    maxDepthReached: number;
    truncatedFiles: number;
    skippedCount: number;
    engineNote: string;
  };
}

export interface ResponseHeadersMap {
  [key: string]: string;
}
