import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeAssets } from './analyzer';
import { getExtensionFiles } from './extensionBuilder';
import {
  buildLineIndex,
  extractCodeContext,
  offsetToLineCol,
  splitIntoOverlappingChunks,
  tokenizeCodeLine,
} from './largeFileScanner';
import { categorizeEndpointGroup, extractReferencedAssetUrls } from './recursiveCrawler';

test('largeFileScanner: O(log L) line indexing and overlapping chunks detect bugs past 2.9 MB', () => {
  const fillerLine = 'const item = { id: 1, name: "catalog-entry-safe" };\n';
  const fillerCount = Math.ceil(2_900_000 / fillerLine.length);
  const bigJs =
    fillerLine.repeat(fillerCount) +
    'export function lateDanger(x) { return eval("(" + x + ")"); }\n' +
    'const lateEndpoint = "/api/v2/admin/export-ledger";\n';

  assert.ok(bigJs.length > 2_900_000, 'Synthetic bundle should exceed 2.9 MB');

  const idx = buildLineIndex(bigJs);
  const evalOffset = bigJs.indexOf('eval(');
  const pos = offsetToLineCol(idx, bigJs, evalOffset);
  assert.equal(pos.line, fillerCount + 1);
  assert.ok(pos.lineText.includes('eval('));

  const chunks = splitIntoOverlappingChunks(bigJs, 250_000, 2_000);
  assert.ok(chunks.length > 10, 'Multi-MB file should split into overlapping chunks');
  assert.equal(chunks[0].isFirst, true);
  assert.equal(chunks[chunks.length - 1].isLast, true);

  const report = analyzeAssets({
    targetName: 'huge-bundle-test',
    sourceMode: 'upload',
    assets: [
      {
        id: 'big-1',
        name: 'huge.bundle.js',
        kind: 'javascript',
        sizeBytes: bigJs.length,
        content: bigJs,
        origin: 'uploaded',
      },
    ],
  });

  const evalFinding = report.findings.find(
    (f) => !f.suppressed && f.file === 'huge.bundle.js' && /eval/i.test(f.title)
  );
  assert.ok(evalFinding, 'Must detect eval() placed past 2.9 MB (beyond old 450 KB/2 MB cap)');
  assert.equal(evalFinding.line, fillerCount + 1);

  const lateEp = report.endpoints.find((e) => e.value === '/api/v2/admin/export-ledger');
  assert.ok(lateEp, 'Must discover endpoints placed past 2.9 MB');
  assert.equal(lateEp.categoryGroup, 'auth-admin');
});

test('extractCodeContext handles surrounding lines and minified single-line slices', () => {
  const src = ['line1', 'line2', 'line3', 'const bad = eval(x);', 'line5', 'line6', 'line7'].join('\n');
  const ctx = extractCodeContext(src, 4, { radius: 2 });
  assert.equal(ctx.lines.length, 5);
  assert.equal(ctx.lines[2].lineNumber, 4);
  assert.equal(ctx.lines[2].isTarget, true);

  const minified = `${'a=1;'.repeat(200)}document.write(q);${'b=2;'.repeat(200)}`;
  const minCtx = extractCodeContext(minified, 1, {
    radius: 0,
    snippetHint: 'document.write(q)',
    maxLineChars: 120,
  });
  assert.equal(minCtx.lines[0].isMinifiedSlice, true);
  assert.ok(minCtx.lines[0].text.includes('document.write(q)'));
});

test('tokenizeCodeLine safely produces token objects without HTML tags', () => {
  const tokens = tokenizeCodeLine('const url = "https://api.example.com"; // note', 'javascript');
  assert.ok(tokens.some((t) => t.type === 'keyword' && t.value === 'const'));
  assert.ok(tokens.some((t) => t.type === 'string' && t.value.includes('api.example.com')));
  assert.ok(tokens.some((t) => t.type === 'comment'));
});

test('recursiveCrawler extracts nested JS/TS/CSS/XML/.env/map references and blocks cross-origin', () => {
  const jsSample = `
    import helper from './utils/helper.ts';
    const chunk = () => import('/_next/static/chunks/checkout-99.js');
    const worker = importScripts('/sw-sub.js');
    const cfg = '/config/app.yaml';
    const xml = '/sitemap.xml';
    const external = 'https://evil.example.org/payload.js';
    const style = '/styles/theme.css';
    //# sourceMappingURL=main.js.map
  `;
  const refs = extractReferencedAssetUrls(jsSample, 'https://shop.example.com/js/main.js', 'javascript', {
    sameOriginOnly: true,
    includeSourceMaps: true,
  });
  const urls = refs.map((r) => r.url);
  assert.ok(urls.includes('https://shop.example.com/js/utils/helper.ts'));
  assert.ok(urls.includes('https://shop.example.com/_next/static/chunks/checkout-99.js'));
  assert.ok(urls.includes('https://shop.example.com/sw-sub.js'));
  assert.ok(urls.includes('https://shop.example.com/config/app.yaml'));
  assert.ok(urls.includes('https://shop.example.com/sitemap.xml'));
  assert.ok(urls.includes('https://shop.example.com/styles/theme.css'));
  assert.ok(urls.includes('https://shop.example.com/js/main.js.map'));
  assert.ok(!urls.some((u) => u.includes('evil.example.org')));

  const cssRefs = extractReferencedAssetUrls(
    '@import url("/css/base.css"); .icon { background: url("/img/logo.svg"); } .bg { background: url("/img/photo.png"); }',
    'https://shop.example.com/css/app.css',
    'css'
  );
  assert.ok(cssRefs.some((r) => r.url.endsWith('/css/base.css')));
  assert.ok(cssRefs.some((r) => r.url.endsWith('/img/logo.svg')));
  assert.ok(!cssRefs.some((r) => r.url.endsWith('.png')), 'Binary images must be skipped');
});

test('categorizeEndpointGroup reduces noise like js-recon-scanner', () => {
  assert.equal(categorizeEndpointGroup('/api/v1/orders', 'rest-api'), 'app-endpoint');
  assert.equal(categorizeEndpointGroup('/admin/users', 'admin-or-internal'), 'auth-admin');
  assert.equal(categorizeEndpointGroup('https://www.googletagmanager.com/gtm.js', 'external-url'), 'analytics-tracking');
  assert.equal(categorizeEndpointGroup('https://fonts.googleapis.com/css2?family=Inter', 'external-url'), 'media-embed');
});

test('Chrome Extension v3.0 package includes IndexedDB, recursive crawler, and code editor', () => {
  const files = getExtensionFiles();
  const manifest = JSON.parse(files.find((f) => f.path === 'manifest.json')!.content);
  assert.equal(manifest.version, '3.0.0');
  assert.ok(files.some((f) => f.path === 'idb.js'));
  const contentJs = files.find((f) => f.path === 'content.js')!.content;
  assert.ok(contentJs.includes('MAX_HTML_BYTES = 12000000'));
  assert.ok(contentJs.includes('MAX_ASSET_BYTES = 10000000'));
  assert.ok(contentJs.includes('extractRefs'));
  const viewerHtml = files.find((f) => f.path === 'viewer.html')!.content;
  assert.ok(viewerHtml.includes('Edit Mode'));
  assert.ok(viewerHtml.includes('Prev Bug'));
});
