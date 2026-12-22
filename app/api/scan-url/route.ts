import dns from 'node:dns/promises';
import net from 'node:net';
import { NextRequest, NextResponse } from 'next/server';
import { analyzeAssets, detectAssetKind } from '@/lib/analyzer';
import { extractReferencedAssetUrls } from '@/lib/recursiveCrawler';
import type { AnalyzedAsset, ResponseHeadersMap } from '@/lib/types';
import { isPrivateOrReservedIp, validatePublicUrl } from '@/lib/urlGuard';

export const runtime = 'nodejs';

// Generous enterprise passive-scan limits (still bounded to protect server memory)
const MAX_HTML_BYTES = 10_000_000;      // 10 MB root HTML
const MAX_ASSET_BYTES = 12_000_000;     // 12 MB per JS/TS/CSS/XML/JSON/.env file
const MAX_TOTAL_BYTES = 40_000_000;     // 40 MB total bundle budget per scan
const MAX_ASSETS = 40;                  // Up to 40 discovered files recursively
const MAX_SOURCE_MAPS = 8;              // Up to 8 referenced same-origin source maps
const MAX_CONCURRENCY = 5;
const MAX_REDIRECTS = 3;
const FETCH_TIMEOUT_MS = 12_000;

async function assertHostnameResolvesPublic(hostname: string): Promise<void> {
  const stripped = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(stripped) !== 0) {
    if (isPrivateOrReservedIp(stripped)) {
      throw new Error('Target resolves to a private or reserved IP address.');
    }
    return;
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error('Could not resolve target hostname.');
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error('Target resolves to a private, loopback, or reserved IP address.');
    }
  }
}

async function readBodyLimited(
  response: Response,
  maxBytes: number
): Promise<{ text: string; truncated: boolean; byteLength: number }> {
  if (!response.body) return { text: '', truncated: false, byteLength: 0 };
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      truncated = true;
      const keep = Math.max(0, value.byteLength - (total - maxBytes));
      if (keep > 0) chunks.push(value.slice(0, keep));
      try {
        await reader.cancel();
      } catch {
        // Ignore cancellation errors
      }
      break;
    }
    chunks.push(value);
  }

  const finalLen = Math.min(total, maxBytes);
  const merged = new Uint8Array(finalLen);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return {
    text: new TextDecoder('utf-8', { fatal: false }).decode(merged),
    truncated,
    byteLength: finalLen,
  };
}

async function safeGet(rawUrl: string, maxBytes: number, redirectDepth = 0): Promise<{
  finalUrl: string;
  contentType: string;
  headers: ResponseHeadersMap;
  text: string;
  truncated: boolean;
  byteLength: number;
}> {
  const check = validatePublicUrl(rawUrl);
  if (!check.allowed || !check.normalizedUrl || !check.hostname) {
    throw new Error(check.reason || 'URL rejected by security policy.');
  }
  await assertHostnameResolvesPublic(check.hostname);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    const res = await fetch(check.normalizedUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'LensAudit-Passive-Auditor/2.0',
        Accept: 'text/html,application/javascript,text/javascript,text/css,application/json,application/xml,text/plain;q=0.9,*/*;q=0.1',
      },
      cache: 'no-store',
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location || redirectDepth >= MAX_REDIRECTS) {
        throw new Error('Too many redirects or missing redirect target.');
      }
      const nextUrl = new URL(location, check.normalizedUrl).toString();
      return safeGet(nextUrl, maxBytes, redirectDepth + 1);
    }

    if (!res.ok) {
      throw new Error(`Target responded with HTTP ${res.status}.`);
    }

    const headers: ResponseHeadersMap = {};
    res.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });

    const contentType = headers['content-type'] || '';
    const body = await readBodyLimited(res, maxBytes);
    return {
      finalUrl: check.normalizedUrl,
      contentType,
      headers,
      ...body,
    };
  } finally {
    clearTimeout(timer);
  }
}

interface QueueItem {
  url: string;
  depth: number;
  discoveredFrom: string;
  priority: number;
}

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON request body.' }, { status: 400 });
  }

  const rawUrl =
    body && typeof body === 'object' && 'url' in body && typeof (body as { url: unknown }).url === 'string'
      ? (body as { url: string }).url
      : '';
  const includeSourceMaps = Boolean(
    body && typeof body === 'object' && 'includeSourceMaps' in body && (body as { includeSourceMaps: unknown }).includeSourceMaps
  );
  const rawDepth =
    body && typeof body === 'object' && 'crawlDepth' in body && typeof (body as { crawlDepth: unknown }).crawlDepth === 'number'
      ? (body as { crawlDepth: number }).crawlDepth
      : 2;
  const maxDepth = Math.max(1, Math.min(3, Math.floor(rawDepth)));

  const validation = validatePublicUrl(rawUrl);
  if (!validation.allowed || !validation.normalizedUrl) {
    return NextResponse.json(
      { error: validation.reason || 'Please enter a valid public http(s) URL.' },
      { status: 400 }
    );
  }

  try {
    const page = await safeGet(validation.normalizedUrl, MAX_HTML_BYTES);
    const pageUrlObj = new URL(page.finalUrl);
    const pageHost = pageUrlObj.hostname;
    const rootName = pageUrlObj.pathname === '/' ? 'index.html' : pageUrlObj.pathname.slice(1) || 'index.html';

    let bytesFetched = page.byteLength;
    let maxDepthReached = 0;
    let sourceMapsFetched = 0;
    let skippedCount = 0;
    const visited = new Set<string>([page.finalUrl]);

    const rootAsset: AnalyzedAsset = {
      id: 'asset-main-doc',
      name: rootName,
      url: page.finalUrl,
      kind: detectAssetKind(rootName, page.contentType),
      sizeBytes: page.byteLength,
      content: page.text,
      origin: 'first-party',
      contentType: page.contentType,
      depth: 0,
      discoveredFrom: 'root-url',
      truncated: page.truncated,
    };

    const assets: AnalyzedAsset[] = [rootAsset];
    const queue: QueueItem[] = [];

    const enqueueRefsFromAsset = (asset: AnalyzedAsset) => {
      const nextDepth = (asset.depth ?? 0) + 1;
      if (nextDepth > maxDepth || !asset.url) return;
      const refs = extractReferencedAssetUrls(asset.content, asset.url, asset.kind, {
        sameOriginOnly: true,
        includeSourceMaps,
        maxRefs: 120,
      });
      for (const ref of refs) {
        if (visited.has(ref.url)) continue;
        if (ref.ext === 'map' && sourceMapsFetched >= MAX_SOURCE_MAPS) continue;
        visited.add(ref.url);
        queue.push({
          url: ref.url,
          depth: nextDepth,
          discoveredFrom: asset.name,
          priority: ref.priority,
        });
      }
      queue.sort((a, b) => a.depth - b.depth || a.priority - b.priority);
    };

    enqueueRefsFromAsset(rootAsset);

    // BFS recursive crawl across HTML -> JS/TS/CSS/XML/JSON -> nested JS chunks -> depth 3
    let idxCounter = 0;
    while (queue.length > 0 && assets.length < MAX_ASSETS && bytesFetched < MAX_TOTAL_BYTES) {
      const batch = queue.splice(0, Math.min(MAX_CONCURRENCY, MAX_ASSETS - assets.length));
      const settled = await Promise.allSettled(
        batch.map((item) => {
          const remainingBudget = Math.max(0, MAX_TOTAL_BYTES - bytesFetched);
          const cap = Math.min(MAX_ASSET_BYTES, remainingBudget);
          return safeGet(item.url, cap);
        })
      );

      for (let i = 0; i < settled.length; i++) {
        const res = settled[i];
        const item = batch[i];
        if (res.status !== 'fulfilled') {
          skippedCount++;
          continue;
        }
        const parsed = new URL(item.url);
        const isMap = parsed.pathname.toLowerCase().endsWith('.map');
        if (isMap) {
          if (sourceMapsFetched >= MAX_SOURCE_MAPS) continue;
          sourceMapsFetched++;
        }

        const kind = isMap ? 'sourcemap' : detectAssetKind(parsed.pathname, res.value.contentType);
        const name =
          parsed.pathname.split('/').filter(Boolean).slice(-2).join('/') ||
          `asset-${idxCounter + 1}`;
        bytesFetched += res.value.byteLength;
        maxDepthReached = Math.max(maxDepthReached, item.depth);

        const nextAsset: AnalyzedAsset = {
          id: `asset-rec-${idxCounter++}`,
          name,
          url: item.url,
          kind,
          sizeBytes: res.value.byteLength,
          content: res.value.text,
          origin: 'first-party',
          contentType: res.value.contentType,
          depth: item.depth,
          discoveredFrom: item.discoveredFrom,
          truncated: res.value.truncated,
        };
        assets.push(nextAsset);

        // Recursively crawl JS/TS/HTML/CSS/JSON/XML assets for nested chunks & files
        if (
          (kind === 'javascript' || kind === 'html' || kind === 'css' || kind === 'json' || kind === 'xml') &&
          item.depth < maxDepth
        ) {
          enqueueRefsFromAsset(nextAsset);
        }
      }
    }

    const truncatedFiles = assets.filter((a) => a.truncated).length;
    const report = analyzeAssets({
      targetName: pageHost,
      targetUrl: page.finalUrl,
      sourceMode: 'live-url',
      assets,
      responseHeaders: page.headers,
      notes: `Recursive passive crawl (depth ${maxDepthReached}/${maxDepth}): fetched ${assets.length} files (${(bytesFetched / (1024 * 1024)).toFixed(2)} MB).`,
      scanTelemetry: {
        bytesFetched,
        urlsDiscovered: visited.size,
        urlsFetched: assets.length,
        maxDepthReached,
        truncatedFiles,
        skippedCount,
        engineNote: includeSourceMaps
          ? 'Recursive BFS crawl including referenced same-origin source maps (.map).'
          : 'Recursive BFS crawl of same-origin HTML, JS/TS chunks, CSS, XML, JSON, and config references.',
      },
    });

    return NextResponse.json({ report });
  } catch (err) {
    const message =
      err instanceof Error && err.name === 'AbortError'
        ? 'Request timed out while fetching target page.'
        : err instanceof Error
          ? err.message
          : 'Unable to fetch target URL.';
    return NextResponse.json({ error: message }, { status: 422 });
  }
}
