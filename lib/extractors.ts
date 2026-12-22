import type {
  AnalyzedAsset,
  NextRouteEntry,
  ReconstructedRequest,
  ResponseHeadersMap,
  SourceMapEntry,
  SubdomainEntry,
} from './types';

// Helper to avoid circular import
function redactHeaderValue(name: string, val: string): string {
  if (/^(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|proxy-authorization)$/i.test(name)) {
    return '[REDACTED]';
  }
  return val.slice(0, 120);
}

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.in', 'co.jp', 'com.br', 'gov.in',
]);

export function getApexDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function classifySubdomainEnv(hostname: string): SubdomainEntry['environment'] {
  const sub = hostname.toLowerCase();
  if (/(?:^|[.-])(staging|stage|dev|qa|uat|sandbox|preview|test|beta)(?:[.-]|$)/.test(sub)) {
    return 'staging-or-dev';
  }
  if (/(?:^|[.-])(admin|internal|portal|console|grafana|jenkins|kibana|vault|metrics)(?:[.-]|$)/.test(sub)) {
    return 'admin-or-internal';
  }
  if (/(?:^|[.-])(rpc|mainnet|testnet|node|eth|bsc|polygon|sol|ipfs|alchemy|infura)(?:[.-]|$)/.test(sub)) {
    return 'web3-rpc';
  }
  if (/(?:^|[.-])(api|graphql|gql|gateway|ws|wss|socket|stream)(?:[.-]|$)/.test(sub)) {
    return 'api';
  }
  if (/(?:^|[.-])(cdn|static|assets|media|img|images|fonts)(?:[.-]|$)/.test(sub)) {
    return 'cdn-or-static';
  }
  return 'general';
}

function detectCloudProviderHint(hostname: string): string | null {
  const h = hostname.toLowerCase();
  if (h.endsWith('.s3.amazonaws.com') || h.includes('.s3-website')) return 'AWS S3 (review bucket/CNAME)';
  if (h.endsWith('.cloudfront.net')) return 'AWS CloudFront';
  if (h.endsWith('.azurewebsites.net') || h.endsWith('.blob.core.windows.net')) return 'Microsoft Azure';
  if (h.endsWith('.herokuapp.com')) return 'Heroku (verify DNS ownership)';
  if (h.endsWith('.github.io')) return 'GitHub Pages';
  if (h.endsWith('.vercel.app')) return 'Vercel';
  if (h.endsWith('.netlify.app')) return 'Netlify';
  if (h.endsWith('.web.app') || h.endsWith('.firebaseapp.com')) return 'Firebase Hosting';
  if (h.endsWith('.pages.dev') || h.endsWith('.workers.dev')) return 'Cloudflare';
  return null;
}

export function extractSubdomains(assets: AnalyzedAsset[], targetUrl?: string): SubdomainEntry[] {
  const results: SubdomainEntry[] = [];
  const seen = new Set<string>();
  let targetApex: string | null = null;
  if (targetUrl) {
    try {
      targetApex = getApexDomain(new URL(targetUrl).hostname);
    } catch {
      targetApex = null;
    }
  }

  const hostRegex = /\b(?:https?:\/\/|wss?:\/\/)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){2,})\b/gi;
  const ignoreSuffixes = ['.min.js', '.bundle.js', '.map', '.css', '.json', '.png', '.svg', '.jpg', '.woff2', '.html'];

  for (const asset of assets) {
    const content = asset.content || '';
    if (asset.kind === 'bytecode') continue;
    hostRegex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = hostRegex.exec(content)) !== null && results.length < 150) {
      const candidate = (match[1] || '').toLowerCase();
      if (!candidate || candidate.length > 180) continue;
      if (/^\d+\.\d+\.\d+/.test(candidate)) continue; // skip IPv4 / semver strings
      if (ignoreSuffixes.some((ext) => candidate.endsWith(ext))) continue;
      // Ignore JS property access chains like document.location.href or window.parent.postMessage
      if (/^(?:window|document|location|navigator|console|object|array|process|module|exports|event|res|req|props|state|params|data|config|this|self|global)\./i.test(candidate)) {
        continue;
      }
      // Require plausible TLD (alpha 2..12 chars)
      const tld = candidate.split('.').pop() || '';
      if (!/^[a-z]{2,12}$/.test(tld)) continue;
      if (
        /^(?:org|com|net|io|dev|app|ai|xyz|eth|gg|co|uk|in|de|fr|invalid|local|gov|edu|info|me|tv|cloud|tech|site|store|finance|exchange|network|tools|pages|workers|aws|azure|goog)$/.test(
          tld
        ) === false
      ) {
        continue;
      }
      if (seen.has(candidate)) continue;
      seen.add(candidate);

      const line = content.slice(0, match.index).split('\n').length;
      const apex = getApexDomain(candidate);

      results.push({
        id: `sub-${results.length}-${candidate}`,
        hostname: candidate,
        apexDomain: targetApex && apex === targetApex ? `${apex} (target)` : apex,
        environment: classifySubdomainEnv(candidate),
        cloudProviderHint: detectCloudProviderHint(candidate),
        sourceFile: asset.name,
        line,
      });
    }
  }

  return results;
}

export function extractNextRoutes(assets: AnalyzedAsset[]): NextRouteEntry[] {
  const routes: NextRouteEntry[] = [];
  const seen = new Set<string>();

  const pushRoute = (
    route: string,
    routerType: NextRouteEntry['routerType'],
    sourceFile: string,
    notes: string
  ) => {
    const clean = route.replace(/\\"/g, '').trim();
    if (!clean || clean.length > 160 || seen.has(`${routerType}:${clean}`)) return;
    seen.add(`${routerType}:${clean}`);
    routes.push({
      id: `nx-${routes.length}-${clean}`,
      route: clean,
      routerType,
      sourceFile,
      notes,
    });
  };

  for (const asset of assets) {
    const content = asset.content || '';
    if (!content) continue;

    // 1. Parse __NEXT_DATA__ script JSON
    if (asset.kind === 'html') {
      const nextDataRe = /<script[^>]*id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/gi;
      let m: RegExpExecArray | null;
      while ((m = nextDataRe.exec(content)) !== null) {
        try {
          const parsed = JSON.parse(m[1]) as { page?: string; buildId?: string; runtimeConfig?: unknown };
          if (typeof parsed.page === 'string') {
            pushRoute(parsed.page, 'pages-router', asset.name, `Extracted from __NEXT_DATA__ (buildId: ${String(parsed.buildId || 'unknown')}).`);
          }
        } catch {
          // Malformed JSON
        }
      }

      // App/Pages chunks embedded in script tags
      const chunkRe = /\/_next\/static\/chunks\/(app|pages)\/([A-Za-z0-9_[\]()./-]+?)(?:-[a-f0-9]{8,})?\.js/g;
      while ((m = chunkRe.exec(content)) !== null) {
        const routerType = m[1] === 'app' ? 'app-router' : 'pages-router';
        const rawRoute = '/' + m[2].replace(/\/?(?:page|layout|route|loading|error)$/, '');
        pushRoute(rawRoute === '//' ? '/' : rawRoute, routerType, asset.name, 'Referenced Next.js static chunk.');
      }
    }

    // 2. _buildManifest.js / sortedPages arrays
    if (asset.kind === 'javascript' || asset.kind === 'json') {
      const sortedPagesRe = /sortedPages\s*[:=]\s*\[([^\]]{1,2500})\]/g;
      let sp: RegExpExecArray | null;
      while ((sp = sortedPagesRe.exec(content)) !== null) {
        const strRe = /["'](\/[A-Za-z0-9_[\]()./-]*)["']/g;
        let s: RegExpExecArray | null;
        while ((s = strRe.exec(sp[1])) !== null) {
          const r = s[1];
          pushRoute(r, r.startsWith('/api/') ? 'api-route' : 'manifest', asset.name, 'Listed in Next.js build manifest sortedPages.');
        }
      }

      // Explicit Next.js API route paths
      const nextApiRe = /["'`](\/api\/(?:auth|trpc|graphql|[a-zA-Z0-9_[\]-]+)(?:\/[a-zA-Z0-9_[\]-]+)*)["'`]/g;
      let apiM: RegExpExecArray | null;
      while ((apiM = nextApiRe.exec(content)) !== null) {
        pushRoute(apiM[1], 'api-route', asset.name, 'Next.js API / route handler reference.');
      }

      // Server Action headers / references
      if (content.includes('createServerReference') || content.includes('next-action')) {
        const refRe = /createServerReference\(\s*["']([0-9a-f]{16,44})["']/gi;
        let sa: RegExpExecArray | null;
        while ((sa = refRe.exec(content)) !== null) {
          pushRoute(`action:${sa[1].slice(0, 12)}...`, 'server-action', asset.name, 'Next.js Server Action reference ID — verify server-side auth & input validation.');
        }
      }
    }
  }

  return routes;
}

export function parseSourceMaps(assets: AnalyzedAsset[]): {
  summaries: SourceMapEntry[];
  recoveredAssets: AnalyzedAsset[];
} {
  const summaries: SourceMapEntry[] = [];
  const recoveredAssets: AnalyzedAsset[] = [];

  for (const asset of assets) {
    // 1. Parse uploaded/fetched .map JSON directly
    if (asset.kind === 'sourcemap' || asset.name.toLowerCase().endsWith('.map')) {
      try {
        const parsed = JSON.parse(asset.content) as {
          version?: number;
          sources?: string[];
          sourcesContent?: Array<string | null>;
        };
        const sources = Array.isArray(parsed.sources) ? parsed.sources : [];
        const contents = Array.isArray(parsed.sourcesContent) ? parsed.sourcesContent : [];
        const hasEmbeddedContent = contents.some((c) => typeof c === 'string' && c.length > 0);

        summaries.push({
          id: `sm-${summaries.length}-${asset.name}`,
          file: asset.name,
          mapRef: asset.name,
          status: 'parsed',
          sourcesCount: sources.length,
          hasEmbeddedContent,
          sampleSources: sources.slice(0, 8),
          notes: hasEmbeddedContent
            ? `Parsed source map v${parsed.version ?? 3} and recovered ${Math.min(contents.length, 10)} original source files for static analysis.`
            : `Parsed source map v${parsed.version ?? 3} listing ${sources.length} source files (no embedded sourcesContent).`,
        });

        // Recover up to 10 embedded source files (capped safely at 120 KB each)
        let recovered = 0;
        for (let i = 0; i < sources.length && recovered < 10; i++) {
          const srcContent = contents[i];
          if (typeof srcContent !== 'string' || srcContent.trim().length === 0) continue;
          const srcName = sources[i].replace(/^webpack:\/\/\/?/, '').slice(0, 140) || `recovered-${i}.js`;
          if (/node_modules\//.test(srcName)) continue; // skip vendor deps to reduce noise
          recovered++;
          recoveredAssets.push({
            id: `smr-${asset.id}-${i}`,
            name: `[map] ${srcName}`,
            kind: srcName.endsWith('.css') ? 'css' : 'javascript',
            sizeBytes: srcContent.length,
            content: srcContent.slice(0, 120_000),
            origin: 'sourcemap-recovered',
          });
        }
      } catch {
        summaries.push({
          id: `sm-${summaries.length}-${asset.name}`,
          file: asset.name,
          mapRef: asset.name,
          status: 'invalid',
          sourcesCount: 0,
          hasEmbeddedContent: false,
          sampleSources: [],
          notes: 'File has .map extension but could not be parsed as valid Source Map JSON.',
        });
      }
      continue;
    }

    // 2. Detect sourceMappingURL comments inside JS/CSS
    if (asset.kind === 'javascript' || asset.kind === 'css') {
      const smRe = /[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g;
      let m: RegExpExecArray | null;
      while ((m = smRe.exec(asset.content)) !== null) {
        const ref = m[1].trim();
        const isDataUri = ref.startsWith('data:application/json');
        summaries.push({
          id: `sm-${summaries.length}-${asset.name}`,
          file: asset.name,
          mapRef: isDataUri ? 'inline data:application/json source map' : ref,
          status: isDataUri ? 'parsed' : 'referenced-only',
          sourcesCount: 0,
          hasEmbeddedContent: isDataUri,
          sampleSources: [],
          notes: isDataUri
            ? 'Inline base64 source map embedded directly in bundle.'
            : 'Public sourceMappingURL referenced — upload the .map file or enable same-origin source map check during authorized reviews.',
        });
      }
    }
  }

  return { summaries, recoveredAssets };
}

export function buildCurlTemplate(method: string, url: string, headers: Record<string, string>, bodyKeys: string[]): string {
  const safeMethod = method.toUpperCase().replace(/[^A-Z]/g, '') || 'GET';
  const safeUrl = url.replace(/'/g, "'\\''");
  const lines = [`curl -X ${safeMethod} '${safeUrl}'`];
  for (const [k, v] of Object.entries(headers)) {
    const cleanKey = k.replace(/[^A-Za-z0-9-]/g, '');
    if (!cleanKey) continue;
    lines.push(`  -H '${cleanKey}: ${redactHeaderValue(cleanKey, v).replace(/'/g, "'\\''")}'`);
  }
  if (bodyKeys.length > 0 && !['GET', 'HEAD'].includes(safeMethod)) {
    const sampleBody: Record<string, string> = {};
    for (const key of bodyKeys.slice(0, 8)) sampleBody[key] = '<value>';
    const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === 'content-type');
    if (!hasContentType) {
      lines.push(`  -H 'Content-Type: application/json'`);
    }
    lines.push(`  -d '${JSON.stringify(sampleBody)}'`);
  }
  return lines.join(' \\\n');
}

export function parseHarAssets(assets: AnalyzedAsset[]): {
  requests: ReconstructedRequest[];
  responseHeaders: ResponseHeadersMap;
  virtualAssets: AnalyzedAsset[];
} {
  const requests: ReconstructedRequest[] = [];
  const responseHeaders: ResponseHeadersMap = {};
  const virtualAssets: AnalyzedAsset[] = [];

  for (const asset of assets) {
    if (asset.kind !== 'har') continue;
    try {
      const har = JSON.parse(asset.content) as {
        log?: {
          entries?: Array<{
            request?: {
              method?: string;
              url?: string;
              headers?: Array<{ name: string; value: string }>;
              postData?: { text?: string; mimeType?: string };
            };
            response?: {
              status?: number;
              headers?: Array<{ name: string; value: string }>;
              content?: { text?: string; mimeType?: string };
            };
          }>;
        };
      };
      const entries = har?.log?.entries ?? [];
      for (const [idx, entry] of entries.slice(0, 60).entries()) {
        const req = entry.request;
        if (!req?.url) continue;
        const headers: Record<string, string> = {};
        let authDetected = false;
        for (const h of req.headers ?? []) {
          if (!h?.name) continue;
          const lower = h.name.toLowerCase();
          if (lower === 'authorization' || lower === 'cookie' || lower === 'x-api-key') {
            authDetected = true;
          }
          headers[h.name] = redactHeaderValue(h.name, String(h.value ?? ''));
        }

        const bodyKeys: string[] = [];
        if (req.postData?.text) {
          try {
            const parsedBody = JSON.parse(req.postData.text);
            if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
              bodyKeys.push(...Object.keys(parsedBody).slice(0, 12));
            }
          } catch {
            // Non-JSON payload
          }
        }

        const method = (req.method || 'GET').toUpperCase();
        requests.push({
          id: `har-${idx}-${method}`,
          method,
          url: req.url,
          source: 'har',
          sourceFile: asset.name,
          line: idx + 1,
          headers,
          bodyKeys,
          curlTemplate: buildCurlTemplate(method, req.url, headers, bodyKeys),
          authDetected,
          notes: authDetected
            ? 'Authenticated request captured in HAR (auth headers redacted).'
            : 'Captured in HAR archive.',
        });

        // Capture response headers from first HTML or API entry
        for (const rh of entry.response?.headers ?? []) {
          if (rh?.name && !responseHeaders[rh.name.toLowerCase()]) {
            responseHeaders[rh.name.toLowerCase()] = String(rh.value ?? '');
          }
        }

        // Feed text response bodies (JS/HTML/JSON) into static analyzer safely
        const text = entry.response?.content?.text;
        const mime = entry.response?.content?.mimeType || '';
        if (typeof text === 'string' && text.length > 0 && /html|javascript|json|css/i.test(mime) && virtualAssets.length < 8) {
          let shortName = `har-res-${idx + 1}`;
          try {
            shortName = `[har] ${new URL(req.url).pathname.split('/').pop() || 'index.html'}`;
          } catch {
            // keep default
          }
          virtualAssets.push({
            id: `har-v-${asset.id}-${idx}`,
            name: shortName,
            kind: /css/i.test(mime) ? 'css' : /json/i.test(mime) ? 'json' : /html/i.test(mime) ? 'html' : 'javascript',
            sizeBytes: text.length,
            content: text.slice(0, 120_000),
            origin: 'uploaded',
          });
        }
      }
    } catch {
      // Malformed HAR JSON
    }
  }

  return { requests, responseHeaders, virtualAssets };
}
