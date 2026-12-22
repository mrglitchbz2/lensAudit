import test from 'node:test';
import assert from 'node:assert/strict';
import { beautifyAssetContent } from './jsBeautifier';
import {
  applyCustomRules,
  detectDependencyConfusionHints,
  extractInterestingParams,
  fingerprintJsLibraries,
} from './jsRecon';
import { diffScanReports } from './scanDiff';
import { analyzeAssets } from './analyzer';
import { generateCsvReport, generateSarifReport } from './reportGenerator';
import { SAMPLE_BUNDLES } from './sampleBundles';
import { getExtensionFiles } from './extensionBuilder';

test('beautifyAssetContent formats minified JS, JSON, and HTML cleanly', () => {
  const js = beautifyAssetContent('function a(x){if(x){return "{not-a-brace}";}return 1;}', 'javascript');
  assert.ok(js.includes('\n'));
  assert.ok(js.includes('"{not-a-brace}"'));

  const json = beautifyAssetContent('{"a":1,"b":[2,3]}', 'json');
  assert.ok(json.includes('\n  "a": 1'));

  const html = beautifyAssetContent('<div><span>ok</span></div>', 'html');
  assert.ok(html.includes('\n  <span>ok</span>'));
});

test('extractInterestingParams discovers URL, searchParams, template, and object parameters', () => {
  const params = extractInterestingParams([
    {
      id: 'p1',
      name: 'app.js',
      kind: 'javascript',
      sizeBytes: 300,
      content: `
        const u = "/auth?redirect=https://example.com&debug=1";
        const r = new URLSearchParams(location.search).get("returnTo");
        const ep = "/api/orders/:orderId";
        const body = { feePercent: 0.2, isAdmin: false };
      `,
    },
  ]);

  const names = new Set(params.map((p) => p.name.toLowerCase()));
  assert.ok(names.has('redirect'));
  assert.ok(names.has('debug'));
  assert.ok(names.has('returnto'));
  assert.ok(names.has('orderid'));
  assert.ok(names.has('feepercent'));
  assert.ok(names.has('isadmin'));
});

test('fingerprintJsLibraries detects versions and offline advisories; dependency hints remain offline', () => {
  const assets = [
    {
      id: 'h1',
      name: 'index.html',
      kind: 'html' as const,
      sizeBytes: 200,
      content: '<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>',
    },
    {
      id: 'p1',
      name: 'package.json',
      kind: 'json' as const,
      sizeBytes: 200,
      content: JSON.stringify({
        dependencies: { lodash: '4.17.15', ethers: '5.7.2', 'internal-wallet-bridge': '1.0.0' },
      }),
    },
  ];

  const libs = fingerprintJsLibraries(assets);
  const byName = new Map(libs.map((l) => [l.name, l]));
  assert.equal(byName.get('jQuery')?.version, '3.4.1');
  assert.ok(byName.get('jQuery')?.advisory?.includes('CVE-2020-11022'));
  assert.equal(byName.get('Lodash')?.severity, 'high');
  assert.equal(byName.get('ethers.js')?.version, '5.7.2');

  const hints = detectDependencyConfusionHints(assets);
  assert.equal(hints.length, 1);
  assert.equal(hints[0].packageName, 'internal-wallet-bridge');
});

test('applyCustomRules runs enabled regex rules and masks secret rules', () => {
  const fakeVal = ['internal', 'token', '99999999'].join('_');
  const findings = applyCustomRules(
    [
      {
        id: 'c1',
        name: 'custom.js',
        kind: 'javascript',
        sizeBytes: 100,
        content: `const t = "${fakeVal}";\n// const ignored = "${fakeVal}";`,
      },
    ],
    [
      {
        id: 'r1',
        name: 'Internal token pattern',
        pattern: 'internal_token_[0-9]+',
        severity: 'high',
        category: 'Internal',
        isSecret: true,
        enabled: true,
      },
      {
        id: 'r2',
        name: 'Disabled invalid rule',
        pattern: '[unclosed',
        severity: 'low',
        category: 'Test',
        enabled: true,
      },
    ]
  );

  assert.equal(findings.length, 2);
  const active = findings.filter((f) => !f.suppressed);
  assert.equal(active.length, 1);
  assert.ok(!active[0].evidenceMasked.includes(fakeVal));
  assert.ok(active[0].evidenceMasked.includes('•'));
});

test('diffScanReports accurately reports new/resolved findings, endpoints, and library drift', () => {
  const b1 = analyzeAssets({
    targetName: 'Baseline',
    sourceMode: 'sample',
    assets: SAMPLE_BUNDLES[0].assets,
    responseHeaders: SAMPLE_BUNDLES[0].responseHeaders,
  });
  const b2 = analyzeAssets({
    targetName: 'Current',
    sourceMode: 'sample',
    assets: SAMPLE_BUNDLES[1].assets,
    responseHeaders: SAMPLE_BUNDLES[1].responseHeaders,
  });

  const diff = diffScanReports(b1, b2);
  assert.ok(diff.newFindings.length > 0);
  assert.ok(diff.resolvedFindings.length > 0);
  assert.ok(diff.addedEndpoints.length > 0);
  assert.ok(diff.libraryChanges.length > 0);
});

test('SARIF v2.1.0 and CSV exporters emit valid output and neutralize formula injection', () => {
  const report = analyzeAssets({
    targetName: 'Export Test',
    sourceMode: 'paste',
    assets: [
      {
        id: 'e1',
        name: 'evil.js',
        kind: 'javascript',
        sizeBytes: 80,
        content: 'const x = "=CMD|calc"; el.innerHTML = userInput;',
      },
    ],
  });

  const sarif = JSON.parse(generateSarifReport(report));
  assert.equal(sarif.version, '2.1.0');
  assert.ok(Array.isArray(sarif.runs[0].results));
  assert.ok(sarif.runs[0].results.length > 0);

  const csv = generateCsvReport(report);
  assert.ok(csv.includes('Rule ID'));
  // Ensure any custom formula-prefixed cell is neutralized with a leading apostrophe
  const injectedReport = {
    ...report,
    findings: [
      {
        ...report.findings[0],
        title: '=SUM(A1:A2)',
        suppressed: false,
      },
    ],
  };
  const injectedCsv = generateCsvReport(injectedReport);
  assert.ok(injectedCsv.includes(`"'=SUM(A1:A2)"`));
});

test('extensionBuilder v3.0 includes side panel, isolated overlay, IndexedDB, and code editor', () => {
  const files = getExtensionFiles();
  const paths = new Set(files.map((f) => f.path));
  assert.ok(paths.has('idb.js'));
  assert.ok(paths.has('overlay.js'));
  assert.ok(paths.has('sidepanel.html'));
  assert.ok(paths.has('sidepanel.js'));
  assert.ok(paths.has('viewer.html'));
  assert.ok(paths.has('viewer.js'));

  const manifest = JSON.parse(files.find((f) => f.path === 'manifest.json')!.content);
  assert.equal(manifest.version, '3.0.0');
  assert.ok(manifest.permissions.includes('sidePanel'));
});
