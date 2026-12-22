import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeAssets, auditResponseHeaders, detectAssetKind, maskSecret } from './analyzer';
import { SAMPLE_BUNDLES } from './sampleBundles';

test('maskSecret redacts middle characters while preserving short boundary hints', () => {
  assert.equal(maskSecret('abc'), '••••');
  assert.equal(maskSecret('1234567890'), '12••••••90');
  const masked = maskSecret('EXAMPLE_LONG_SECRET_KEY_VALUE');
  assert.ok(masked.startsWith('EXAM'));
  assert.ok(masked.endsWith('ALUE'));
  assert.ok(masked.includes('•'));
  assert.ok(!masked.includes('LONG_SECRET'));
});

test('detectAssetKind classifies common web and web3 file types accurately', () => {
  assert.equal(detectAssetKind('index.html'), 'html');
  assert.equal(detectAssetKind('bundle.mjs'), 'javascript');
  assert.equal(detectAssetKind('styles.css'), 'css');
  assert.equal(detectAssetKind('Token.sol'), 'solidity');
  assert.equal(detectAssetKind('.env.production'), 'env');
  assert.equal(detectAssetKind('capture.har'), 'har');
  assert.equal(detectAssetKind('unknown', 'application/json; charset=utf-8'), 'json');
});

test('analyzeAssets detects Web3 and Web2 issues in synthetic sample bundle', () => {
  const web3 = SAMPLE_BUNDLES.find((b) => b.id === 'web3-defi-sample');
  assert.ok(web3);
  const report = analyzeAssets({
    targetName: web3.targetName,
    targetUrl: web3.targetUrl,
    sourceMode: 'sample',
    assets: web3.assets,
    responseHeaders: web3.responseHeaders,
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('LA-W3-001') || ruleIds.has('AST-W3-APPROVE'), 'Should detect MaxUint256 unlimited approval');
  assert.ok(ruleIds.has('LA-W3-002') || ruleIds.has('AST-W3-ETHSIGN'), 'Should detect eth_sign blind signing');
  assert.ok(ruleIds.has('LA-W3-003'), 'Should detect Permit2 pattern');
  assert.ok(ruleIds.has('LA-W3-004'), 'Should detect insecure http RPC');
  assert.ok(ruleIds.has('LA-W3-005'), 'Should detect tx.origin in Solidity');
  assert.ok(ruleIds.has('LA-SRI-001'), 'Should detect missing SRI on external script');
  assert.ok(ruleIds.has('LA-JWT-001'), 'Should detect unsigned JWT alg:none');
  assert.ok(ruleIds.has('LA-XSS-001'), 'Should detect innerHTML sink');
  assert.ok(ruleIds.has('LA-DOM-001'), 'Should detect postMessage wildcard');
  assert.ok(ruleIds.has('LA-SEC-001'), 'Should detect AWS-style key pattern');

  assert.ok(report.endpoints.some((ep) => ep.value.includes('/api/v2/orders/')));
  assert.ok(report.endpoints.some((ep) => ep.kind === 'websocket'));
  assert.ok(report.thirdParty.some((tp) => tp.domain === 'cdn.jsdelivr.net' && tp.hasSri === false));
  assert.ok(report.sensitiveMatches.every((s) => s.maskedValue.includes('•')));
  const activeFindings = report.findings.filter((f) => !f.suppressed);
  const suppressedFindings = report.findings.filter((f) => f.suppressed);
  assert.equal(report.summary.totalFindings, activeFindings.length);
  assert.equal(report.summary.suppressedCount, suppressedFindings.length);
  assert.equal(
    report.summary.critical + report.summary.high + report.summary.medium + report.summary.low + report.summary.info,
    report.summary.totalFindings
  );
});

test('auditResponseHeaders flags wildcard CORS with credentials and missing CSP', () => {
  const audit = auditResponseHeaders({
    'access-control-allow-origin': '*',
    'access-control-allow-credentials': 'true',
    'set-cookie': 'sid=demo; Path=/',
  });

  const csp = audit.find((h) => h.header === 'Content-Security-Policy');
  const cors = audit.find((h) => h.header === 'Access-Control-Allow-Origin');
  const cookie = audit.find((h) => h.header === 'Set-Cookie');
  assert.equal(csp?.status, 'fail');
  assert.equal(cors?.status, 'fail');
  assert.equal(cookie?.status, 'warning');
});

test('analyzeAssets detects Web2 SQL interpolation, GraphQL introspection, and metadata SSRF hint', () => {
  const web2 = SAMPLE_BUNDLES.find((b) => b.id === 'web2-commerce-sample');
  assert.ok(web2);
  const report = analyzeAssets({
    targetName: web2.targetName,
    targetUrl: web2.targetUrl,
    sourceMode: 'sample',
    assets: web2.assets,
    responseHeaders: web2.responseHeaders,
  });

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('LA-SQL-001'));
  assert.ok(ruleIds.has('LA-GQL-001'));
  assert.ok(ruleIds.has('LA-SSRF-001'));
  assert.ok(ruleIds.has('LA-RCE-001') || ruleIds.has('AST-EVAL-001'));
  assert.ok(ruleIds.has('LA-XSS-003'));
  assert.ok(report.endpoints.some((ep) => ep.kind === 'graphql'));
  assert.ok(report.endpoints.some((ep) => ep.kind === 'admin-or-internal'));
});
