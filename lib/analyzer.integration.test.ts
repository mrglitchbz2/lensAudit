import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeJavaScriptAst } from './astAnalyzer';
import { analyzeEvmBytecode } from './bytecodeAnalyzer';
import { calculateShannonEntropy, evaluateFindingFalsePositive, evaluateSecretCandidate } from './entropy';
import { buildCurlTemplate, extractNextRoutes, extractSubdomains, getApexDomain, parseHarAssets, parseSourceMaps } from './extractors';
import { analyzeAssets } from './analyzer';
import { SAMPLE_BUNDLES } from './sampleBundles';
import type { AnalyzedAsset } from './types';

test('Shannon entropy and false-positive suppression filter placeholders, UUIDs, comments, and DOMPurify', () => {
  assert.ok(calculateShannonEntropy('aaaaaaaaaa') < 1);
  assert.ok(calculateShannonEntropy('aB9$xK2!mQ7@pR4#zW8&') > 4);

  const placeholder = evaluateSecretCandidate('your_api_key_placeholder', 'app.js', 'const k = "your_api_key_placeholder";');
  assert.equal(placeholder.suppressed, true);

  const uuid = evaluateSecretCandidate('550e8400-e29b-41d4-a716-446655440000', 'app.js', 'const id = "550e8400-e29b-41d4-a716-446655440000";');
  assert.equal(uuid.suppressed, true);

  const commented = evaluateSecretCandidate('k9Z2mX8pQ4rT7vW1yB5n', 'app.js', '// const token = "k9Z2mX8pQ4rT7vW1yB5n";');
  assert.equal(commented.suppressed, true);

  const highEntropy = evaluateSecretCandidate('k9Z2mX8pQ4rT7vW1yB5nC3dF6gH0jL', 'app.js', 'const token = "k9Z2mX8pQ4rT7vW1yB5nC3dF6gH0jL";');
  assert.equal(highEntropy.suppressed, false);
  assert.ok(highEntropy.confidenceScore >= 70);

  const domPurify = evaluateFindingFalsePositive('LA-XSS-001', 'app.js', 'el.innerHTML = DOMPurify.sanitize(input);', 'high');
  assert.equal(domPurify.suppressed, true);

  const ssrfBlocklist = evaluateFindingFalsePositive('LA-SSRF-001', 'guard.ts', '// block 169.254.169.254 to prevent SSRF', 'high');
  assert.equal(ssrfBlocklist.suppressed, true);
});

test('analyzeJavaScriptAst tracks taint flow, checks postMessage origin validation, reconstructs requests, and flags Web3 risks', () => {
  const asset: AnalyzedAsset = {
    id: 'ast-test',
    name: 'bundle.js',
    kind: 'javascript',
    sizeBytes: 500,
    content: `
      const q = location.search;
      box.innerHTML = q;
      location.href = q;
      eval(q);
      window.addEventListener('message', (event) => {
        if (event.origin !== 'https://trusted.example.com') return;
        console.log(event.data);
      });
      window.addEventListener('message', (event) => {
        doWork(event.data);
      });
      fetch('/api/orders/create', {
        method: 'POST',
        headers: { Authorization: 'Bearer secret-token', 'X-App': 'web' },
        body: JSON.stringify({ amount: 100, recipient: '0x123' }),
      });
      axios.put('/api/profile', { role: 'user' });
      const xhr = new XMLHttpRequest();
      xhr.open('DELETE', '/api/session');
      token.approve(spender, MaxUint256);
      provider.request({ method: 'eth_sign', params: [addr, hash] });
    `,
  };

  const res = analyzeJavaScriptAst(asset);
  assert.equal(res.parsedSuccessfully, true);

  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('AST-XSS-TAINT'));
  assert.ok(ruleIds.has('AST-REDIR-TAINT'));
  assert.ok(ruleIds.has('AST-EVAL-001'));
  assert.ok(ruleIds.has('AST-W3-APPROVE'));
  assert.ok(ruleIds.has('AST-W3-ETHSIGN'));

  // Only the second postMessage listener (without origin check) should be flagged
  const pmFindings = res.findings.filter((f) => f.ruleId === 'AST-PM-001');
  assert.equal(pmFindings.length, 1);

  assert.equal(res.requests.length, 3);
  const fetchReq = res.requests.find((r) => r.source === 'ast-fetch');
  assert.ok(fetchReq);
  assert.equal(fetchReq.method, 'POST');
  assert.equal(fetchReq.authDetected, true);
  assert.equal(fetchReq.headers.Authorization, '[REDACTED]');
  assert.ok(fetchReq.curlTemplate.includes('[REDACTED]'));
  assert.ok(!fetchReq.curlTemplate.includes('secret-token'));
  assert.deepEqual(fetchReq.bodyKeys, ['amount', 'recipient']);
});

test('parseSourceMaps recovers embedded sourcesContent and skips node_modules', () => {
  const mapAsset: AnalyzedAsset = {
    id: 'map-1',
    name: 'app.js.map',
    kind: 'sourcemap',
    sizeBytes: 300,
    content: JSON.stringify({
      version: 3,
      sources: ['webpack:///src/admin.ts', 'webpack:///node_modules/pkg/index.js'],
      sourcesContent: ['fetch("/api/internal/flags");', 'export const noop = 1;'],
    }),
  };

  const { summaries, recoveredAssets } = parseSourceMaps([mapAsset]);
  assert.equal(summaries.length, 1);
  assert.equal(summaries[0].status, 'parsed');
  assert.equal(summaries[0].hasEmbeddedContent, true);
  assert.equal(recoveredAssets.length, 1);
  assert.equal(recoveredAssets[0].name, '[map] src/admin.ts');
  assert.equal(recoveredAssets[0].origin, 'sourcemap-recovered');
});

test('extractSubdomains groups apex domains and tags environments and cloud hints', () => {
  assert.equal(getApexDomain('api.staging.example.co.uk'), 'example.co.uk');
  const subs = extractSubdomains(
    [
      {
        id: 's1',
        name: 'app.js',
        kind: 'javascript',
        sizeBytes: 200,
        content: `
          const a = "https://staging-admin.example.com/login";
          const b = "https://static-bucket.s3.amazonaws.com/file.js";
          const c = "https://preview-app.vercel.app";
          const d = window.location.href;
        `,
      },
    ],
    'https://www.example.com'
  );

  const hosts = new Map(subs.map((s) => [s.hostname, s]));
  assert.equal(hosts.get('staging-admin.example.com')?.environment, 'staging-or-dev');
  assert.ok(hosts.get('staging-admin.example.com')?.apexDomain.includes('(target)'));
  assert.ok(hosts.get('static-bucket.s3.amazonaws.com')?.cloudProviderHint?.includes('AWS S3'));
  assert.equal(hosts.get('preview-app.vercel.app')?.cloudProviderHint, 'Vercel');
  assert.equal(hosts.has('window.location.href'), false);
});

test('extractNextRoutes discovers __NEXT_DATA__, sortedPages, chunks, and server actions', () => {
  const routes = extractNextRoutes([
    {
      id: 'h1',
      name: 'index.html',
      kind: 'html',
      sizeBytes: 400,
      content: `
        <script id="__NEXT_DATA__" type="application/json">{"page":"/dashboard","buildId":"abc123"}</script>
        <script src="/_next/static/chunks/app/settings/page-12345678.js"></script>
      `,
    },
    {
      id: 'j1',
      name: '_buildManifest.js',
      kind: 'javascript',
      sizeBytes: 300,
      content: `
        self.__BUILD_MANIFEST = { sortedPages: ["/admin/users", "/api/billing"] };
        const act = createServerReference("0123456789abcdef0123456789abcdef");
      `,
    },
  ]);

  const found = new Set(routes.map((r) => `${r.routerType}:${r.route}`));
  assert.ok(found.has('pages-router:/dashboard'));
  assert.ok(found.has('app-router:/settings'));
  assert.ok(found.has('manifest:/admin/users'));
  assert.ok(found.has('api-route:/api/billing'));
  assert.ok(routes.some((r) => r.routerType === 'server-action'));
});

test('parseHarAssets redacts auth headers and builds safe cURL templates', () => {
  const curl = buildCurlTemplate('POST', 'https://api.example.com/v1/pay', { Authorization: 'Bearer xyz123', Accept: 'application/json', 'Content-Type': 'application/json' }, ['amount']);
  assert.ok(curl.includes('[REDACTED]'));
  assert.ok(!curl.includes('xyz123'));
  assert.equal((curl.match(/Content-Type:/gi) || []).length, 1);

  const har: AnalyzedAsset = {
    id: 'har1',
    name: 'trace.har',
    kind: 'har',
    sizeBytes: 400,
    content: JSON.stringify({
      log: {
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://api.example.com/v1/withdraw',
              headers: [{ name: 'Authorization', value: 'Bearer secret-bearer-999' }],
              postData: { text: JSON.stringify({ amount: 50, token: 'USDC' }) },
            },
            response: {
              status: 200,
              headers: [{ name: 'Strict-Transport-Security', value: 'max-age=31536000' }],
              content: { mimeType: 'application/json', text: '{"ok":true}' },
            },
          },
        ],
      },
    }),
  };

  const parsed = parseHarAssets([har]);
  assert.equal(parsed.requests.length, 1);
  assert.equal(parsed.requests[0].authDetected, true);
  assert.equal(parsed.requests[0].headers.Authorization, '[REDACTED]');
  assert.ok(!parsed.requests[0].curlTemplate.includes('secret-bearer-999'));
  assert.equal(parsed.responseHeaders['strict-transport-security'], 'max-age=31536000');
  assert.equal(parsed.virtualAssets.length, 1);
});

test('analyzeEvmBytecode skips PUSH immediates, strips CBOR metadata, and flags opcodes, selectors, and proxies', () => {
  // Construct synthetic runtime bytecode:
  // PUSH4 0x32323232 (contains 0x32 bytes INSIDE immediate operand — must NOT be counted as ORIGIN!)
  // PUSH4 0x095ea7b3 (approve)
  // PUSH4 0x3659cfe6 (upgradeTo)
  // PUSH4 0x3ccfd60b (withdraw)
  // DELEGATECALL (f4), SELFDESTRUCT (ff)
  // Trailing CBOR metadata (a264736f6c6343000814) + length 000a
  const core = '633232323263095ea7b3633659cfe6633ccfd60bf4ff';
  const meta = 'a264736f6c6343000814000a';
  const res = analyzeEvmBytecode(`0x${core}${meta}`, 'Vault.runtime.bin');

  assert.equal(res.isValidHex, true);
  assert.equal(res.hasSolidityMetadata, true);
  assert.ok(res.opcodes.some((o) => o.opcode === 'DELEGATECALL'));
  assert.ok(res.opcodes.some((o) => o.opcode === 'SELFDESTRUCT'));
  assert.equal(res.opcodes.some((o) => o.opcode === 'ORIGIN'), false, '0x32 inside PUSH4 immediate must be skipped');

  const sigs = new Set(res.selectors.map((s) => s.signature));
  assert.ok(sigs.has('approve(address,uint256)'));
  assert.ok(sigs.has('upgradeTo(address)'));
  assert.ok(sigs.has('withdraw()'));

  // Minimal EIP-1167 clone proxy detection
  const clone = analyzeEvmBytecode('0x363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3', 'Clone.bin');
  assert.equal(clone.proxyPattern, 'eip-1167-minimal');

  // EIP-1967 implementation storage slot detection
  const eip1967 = analyzeEvmBytecode('0x7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc54600052', 'Proxy.bin');
  assert.equal(eip1967.proxyPattern, 'eip-1967-slot');
});

test('full analyzeAssets integration populates enterprise Turn 2 telemetry on sample bundle', () => {
  const sample = SAMPLE_BUNDLES[0];
  const report = analyzeAssets({
    targetName: sample.targetName,
    targetUrl: sample.targetUrl,
    sourceMode: 'sample',
    assets: sample.assets,
    responseHeaders: sample.responseHeaders,
  });

  assert.ok(report.summary.astAnalyzedFiles > 0, 'Expected AST-analyzed JS files');
  assert.ok(report.summary.suppressedCount > 0, 'Expected suppressed false positives in sample bundle');
  assert.ok(report.summary.sourceMapsFound > 0, 'Expected parsed source maps');
  assert.ok(report.summary.nextRoutesFound > 0, 'Expected extracted Next.js routes');
  assert.ok(report.summary.subdomainsFound > 0, 'Expected extracted subdomains');
  assert.ok(report.summary.reconstructedRequests > 0, 'Expected reconstructed HTTP requests');
  assert.ok(report.summary.bytecodeArtifacts > 0, 'Expected analyzed EVM bytecode artifacts');
  assert.ok(report.sensitiveMatches.every((s) => s.maskedValue.includes('•')));
});
