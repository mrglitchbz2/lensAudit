import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeAssets } from './analyzer';
import { escapeHtml, generateHtmlReport, generateJsonReport, generateMarkdownReport } from './reportGenerator';

test('escapeHtml neutralizes HTML injection characters', () => {
  const input = `<script>alert("xss")</script>'&`;
  assert.equal(escapeHtml(input), '&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&#39;&amp;');
});

test('report exporters escape untrusted target strings and omit raw secrets by default', () => {
  const fakeSecret = ['demo_secret', 'never_leak_this'].join('_');
  const report = analyzeAssets({
    targetName: 'Test <img src=x onerror=alert(1)>',
    targetUrl: 'https://safe.example',
    sourceMode: 'paste',
    assets: [
      {
        id: 't1',
        name: 'app.js',
        kind: 'javascript',
        sizeBytes: 100,
        content: `const api_secret = "${fakeSecret}"; el.innerHTML = "<svg onload=alert(1)>";`,
      },
    ],
  });

  const html = generateHtmlReport(report);
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(!html.includes(fakeSecret));

  const md = generateMarkdownReport(report);
  assert.ok(md.includes('# LensAudit Security Review Report'));
  assert.ok(!md.includes(fakeSecret));

  const json = generateJsonReport(report, false);
  assert.ok(!json.includes(fakeSecret));
  const parsed = JSON.parse(json);
  assert.equal(parsed.summary.filesAnalyzed, 1);
});
